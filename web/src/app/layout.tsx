import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "ZeroLine v7.0 — Verify Zcash PoW & Full 3-Pool NU5 on BNB Chain",
  description:
    "World's first full 3-pool (Transparent + 100%-Shielded Sapling + Orchard) Zcash NU5 ZIP-244 verifier & Equihash (200,9) PoW light client on EVM via EIP-152 blake2f, paired with Maker-Blind BN254 Groth16 zero-nonce exits.",
  icons: { icon: "/icon.svg", shortcut: "/icon.svg" },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable}`}>
      <body className="antialiased bg-[#080708] text-white selection:bg-amber-400/30 selection:text-amber-100">
        {children}
      </body>
    </html>
  );
}
