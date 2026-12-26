"use client";

export function ZeroLineKeynoteArt() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 1200 540"
      className="pointer-events-none absolute inset-0 h-full w-full opacity-55"
      fill="none"
    >
      <defs>
        <radialGradient id="zl-amber-glow" cx="72%" cy="32%" r="48%">
          <stop offset="0%" stopColor="#d97706" stopOpacity="0.28" />
          <stop offset="48%" stopColor="#f59e0b" stopOpacity="0.08" />
          <stop offset="100%" stopColor="#080708" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="zl-arc" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="#f59e0b" stopOpacity="0" />
          <stop offset="45%" stopColor="#f59e0b" stopOpacity="0.65" />
          <stop offset="100%" stopColor="#10b981" stopOpacity="0.85" />
        </linearGradient>
      </defs>
      <rect width="1200" height="540" fill="url(#zl-amber-glow)" />
      {/* Equihash (200,9) concentric verification rings */}
      <g stroke="#f59e0b" strokeOpacity="0.16">
        <circle cx="910" cy="210" r="88" strokeDasharray="4 6" />
        <circle cx="910" cy="210" r="146" strokeOpacity="0.12" />
        <circle cx="910" cy="210" r="214" strokeDasharray="2 8" strokeOpacity="0.1" />
        <circle cx="910" cy="210" r="285" strokeOpacity="0.07" />
      </g>
      {/* 3-Pool ZIP-244 BLAKE2b streams converging into EIP-152 0x09 precompile */}
      <path d="M520 115 C680 115, 750 180, 910 210" stroke="url(#zl-arc)" strokeWidth="1.4" />
      <path d="M480 210 C670 210, 760 210, 910 210" stroke="url(#zl-arc)" strokeWidth="1.8" />
      <path d="M520 305 C680 305, 750 240, 910 210" stroke="url(#zl-arc)" strokeWidth="1.4" />
      <circle cx="910" cy="210" r="6" fill="#f59e0b" />
      <circle cx="910" cy="210" r="14" stroke="#10b981" strokeOpacity="0.7" strokeWidth="1.2" />
      {/* Subtle architectural coordinate hairlines */}
      <line x1="0" y1="210" x2="1200" y2="210" stroke="white" strokeOpacity="0.04" />
      <line x1="910" y1="0" x2="910" y2="540" stroke="white" strokeOpacity="0.04" />
    </svg>
  );
}
