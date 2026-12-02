//! Divider motion state. The caller supplies time only while a spring is live.

use serde::{Deserialize, Serialize};

/// State of one divider in logical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Spring {
    /// Current divider position.
    pub position: f64,
    /// Velocity in logical pixels per second.
    pub velocity: f64,
}

/// Bounds and soft snap points for a divider.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Smallest position permitted by the first window's minimum.
    pub min: f64,
    /// Largest position permitted by the second window or the viewport.
    pub max: f64,
    /// Extent used for one-third, one-half and two-thirds snaps.
    pub extent: f64,
    /// Distance at which a snap can attract the divider.
    pub snap_radius: f64,
}

impl Limits {
    /// Clamps a pointer target and picks its closest in-range soft snap.
    #[must_use]
    pub fn target(self, pointer: f64) -> Option<f64> {
        let Self {
            min,
            max,
            extent,
            snap_radius,
        } = self;
        if ![min, max, extent, snap_radius, pointer]
            .into_iter()
            .all(f64::is_finite)
            || min > max
        {
            return None;
        }
        let pointer = pointer.clamp(min, max);
        Some(
            [extent / 3.0, extent / 2.0, extent * (2.0 / 3.0)]
                .into_iter()
                .filter(|snap| (min..=max).contains(snap) && (snap - pointer).abs() <= snap_radius)
                .min_by(|a, b| (a - pointer).abs().total_cmp(&(b - pointer).abs()))
                .unwrap_or(pointer),
        )
    }
}

/// The advanced motion and whether the adapter needs another frame.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Step {
    /// State to use for the next sample.
    pub spring: Spring,
    /// False once no more work is needed.
    pub moving: bool,
}

impl Spring {
    /// Samples a critically damped spring with the chosen stiffness in inverse
    /// seconds. With a fixed target, one long step and several short steps
    /// agree up to rounding and the subpixel settling threshold.
    #[must_use]
    pub fn advance(self, target: f64, seconds: f64, rate: f64) -> Step {
        let settled = |position| Step {
            spring: Self {
                position,
                velocity: 0.0,
            },
            moving: false,
        };
        if !target.is_finite() {
            return settled(if self.position.is_finite() {
                self.position
            } else {
                0.0
            });
        }
        if !self.position.is_finite()
            || !self.velocity.is_finite()
            || !rate.is_finite()
            || rate <= 0.0
        {
            return settled(target);
        }
        let seconds = if seconds.is_finite() {
            seconds.max(0.0)
        } else {
            0.0
        };
        let time = rate * seconds;
        if time > 64.0 {
            return settled(target);
        }
        let delta = self.position - target;
        let coefficient = self.velocity + rate * delta;
        let decay = (-time).exp();
        let position = target + (delta + coefficient * seconds) * decay;
        let velocity = (self.velocity - time * coefficient) * decay;
        if !position.is_finite()
            || !velocity.is_finite()
            || ((position - target).abs() <= 0.01 && velocity.abs() <= 0.01)
        {
            return settled(target);
        }
        Step {
            spring: Self { position, velocity },
            moving: true,
        }
    }
}

/// Maps divider motion in pixels to the relative sizes used by the saved view.
#[derive(Debug, Clone, Copy)]
pub struct ResizeTrack {
    /// Address of the saved divider.
    pub divider: super::Divider,
    /// Snap points and physical bounds supplied by the local surface.
    pub limits: Limits,
    /// Saved units per logical pixel for this drag's baseline.
    pub units_per_pixel: f64,
    /// Combined saved units of two sides, when moving a shared divider.
    pub pair_total: Option<f64>,
}

impl ResizeTrack {
    /// Returns the durable sizes for a pointer release, independently of how
    /// far the spring has caught up with the pointer.
    #[must_use]
    pub fn release(self, pointer: f64) -> Option<super::geometry::Resize> {
        self.sizes(self.limits.target(pointer)?)
    }

    /// Advances a live divider and returns a placement override. Pass the next
    /// sample only after input arrives or while the returned spring is moving.
    #[must_use]
    pub fn advance(
        self,
        spring: Spring,
        pointer: f64,
        seconds: f64,
        rate: f64,
    ) -> Option<(Step, super::geometry::Resize)> {
        let step = spring.advance(self.limits.target(pointer)?, seconds, rate);
        Some((step, self.sizes(step.spring.position)?))
    }

    /// Keeps a transient divider within its bounds even after a fast reversal.
    fn sizes(self, position: f64) -> Option<super::geometry::Resize> {
        let first = position.clamp(self.limits.min, self.limits.max) * self.units_per_pixel;
        let second = self.pair_total.map(|total| total - first);
        if !super::geometry::valid_fraction(first)
            || second.is_some_and(|value| !super::geometry::valid_fraction(value))
            || second.is_some() == matches!(self.divider, super::Divider::Column(_))
        {
            return None;
        }
        Some(super::geometry::Resize {
            divider: self.divider,
            first,
            second,
        })
    }
}
