#!/bin/sh
# Stand in for the pinned carrier with an Apple RFB greeting and one auth offer.
# Keep the pipe open until the caller cancels or closes it.
printf 'RFB 003.889\n\001\036'
exec cat >/dev/null
