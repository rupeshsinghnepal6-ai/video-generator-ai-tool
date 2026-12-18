// Preview-frame generation on Vercel.
//
// In Muse, generateClip produces a real AI preview frame with
// ctx.tool.generate_media and marks the clip as queued for the Muse
// Video 2 engine. That media tool is a Muse platform capability and does
// not exist in a Vercel Serverless Function, and the Muse Video 2 API
// (api.meta.ai, muse-video-2.0) has not passed a live test yet — its
// first test call never reached Meta (network-blocked from the build VM
// on 2026-12-17), and a render takes minutes, longer than a free-tier
// function may run, so it needs an async job flow rather than one
// synchronous call.
//
// Until the engine is connected on the live hosting, this throws a clear
// "not connected yet" error and generateClip charges no credits. That is
// deliberate: the site never fakes a finished video or a preview frame,
// and never keeps credits for a generation that did not happen.
//
// To connect the real engine later, implement generatePreviewFrame (or
// replace it with an async Muse Video 2 job + status polling) using the
// META_MODEL_API_KEY environment variable set in Vercel — never a key in
// code. The credit deduction/refund flow in api/actions.ts already wraps
// this call exactly like the Muse runtime does.

export class GenerationNotConnectedError extends Error {
  constructor() {
    super(
      "Video generation is not connected on this deployment yet, so no credits were charged. " +
        "Sign-in, credits and your library work — generation switches on once the video engine key is set up on the live site.",
    );
    this.name = "GenerationNotConnectedError";
  }
}

/** False until a real generation engine is wired up above. generateClip
 * checks this before touching credits, so users get a clear message
 * instead of a deduction followed by an automatic refund. */
export function isGenerationConnected(): boolean {
  return false;
}

export type PreviewFrame = { bytes: Uint8Array; contentType: string };

export async function generatePreviewFrame(_args: {
  prompt: string;
  style: string;
  aspect: string;
}): Promise<PreviewFrame> {
  throw new GenerationNotConnectedError();
}
