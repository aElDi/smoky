import { Check, ScanLine } from "lucide-react";

/** Decorative only. Status and actions remain in the adjacent text. */
export function StatusArt({ state }: { state: "alert" | "warn" | "ready" | "clean" }) {
  const shape = "M200 45 Q228 60 251 62 V101 Q251 143 200 169 Q149 143 149 101 V62 Q172 60 200 45Z";
  return (
    <svg className="status-art" overflow="visible" viewBox="0 0 360 214" aria-hidden="true">
      <defs>
        <linearGradient id="glass" x2="0.8" y2="1">
          <stop stopColor="currentColor" stopOpacity=".62" />
          <stop offset=".48" stopColor="currentColor" stopOpacity=".14" />
          <stop offset="1" stopColor="currentColor" stopOpacity=".38" />
        </linearGradient>
        <linearGradient id="rim" x2=".35" y2="1">
          <stop stopColor="white" />
          <stop offset=".65" stopColor="currentColor" stopOpacity=".5" />
          <stop offset="1" stopColor="currentColor" />
        </linearGradient>
        <radialGradient id="aura">
          <stop stopColor="currentColor" stopOpacity=".24" />
          <stop offset="1" stopColor="currentColor" stopOpacity="0" />
        </radialGradient>
      </defs>
      <circle cx="200" cy="107" r="155" fill="url(#aura)" />
      <g fill="none" stroke="currentColor" strokeWidth=".7">
        {Array.from({ length: 28 }, (_, i) => (
          <path key={i} opacity={0.12 + i * 0.008}
            d={`M-12 ${115 + i * 3} C98 ${-60 + i * 7} 98 ${235 - i * 4} 204 107 S308 ${i * 8 - 28} 392 ${28 + i * 4}`} />
        ))}
        <circle cx="200" cy="107" r="83" opacity=".23" />
        <circle cx="200" cy="107" r="96" opacity=".58" strokeDasharray="1 6" strokeWidth="2" />
      </g>
      <path d={shape} fill="#171927" />
      <path d={shape} fill="url(#glass)" stroke="url(#rim)" strokeWidth="2" />
      <path d={shape} fill="none" stroke="currentColor" strokeOpacity=".45"
        transform="translate(200 107) scale(.86) translate(-200 -107)" />
      <g color="#fff">
        {state === "ready" ? <ScanLine x={178} y={82} size={44} strokeWidth={1.6} /> :
          state === "clean" ? <Check x={176} y={80} size={48} strokeWidth={2.2} /> :
          <path d="M200 84v24m0 13v1" stroke="white" strokeWidth="6" strokeLinecap="round" />}
      </g>
    </svg>
  );
}
