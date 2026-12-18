import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ZeroLine v3.4 — Compliant Maker-Blind ZK-HTLC (Zcash Shielded Pool → BNB Chain)",
  description:
    "Non-custodial Shielded ZEC to BNB Chain atomic settlement, Zero-KYC Cold-Start Gas & NoirWallet × RHEA cross-chain liquidity powered by Zcash OP_SHA256 P2SH + BN254 Groth16 Proof-of-Innocence.",
  icons: { icon: "/icon.svg", shortcut: "/icon.svg" },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased selection:bg-amber-400/30 selection:text-amber-200">{children}</body>
    </html>
  );
}
