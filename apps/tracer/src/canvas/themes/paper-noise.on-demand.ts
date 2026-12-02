// SPDX-License-Identifier: AGPL-3.0-only
/** Loads the Paper texture only for presets whose fragment shaders sample it. */
import { getShaderNoiseTexture } from "@paper-design/shaders";

/** Decodes the shared texture before ShaderMount uploads it. */
export async function loadPaperNoise(): Promise<HTMLImageElement> {
  const image = getShaderNoiseTexture();
  if (!image) throw new Error("no Paper shader noise texture");
  await image.decode();
  return image;
}
