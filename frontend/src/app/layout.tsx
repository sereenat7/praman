import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import { AppShell } from "@/components/layout/AppShell";
import { PramanProvider } from "@/components/providers/PramanProvider";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "PRAMAN | External Attack Surface & Supply Chain Intelligence",
  description:
    "AI-Powered External Attack Surface, Vulnerability & Third-Party Supply Chain Intelligence Platform for AU Bank (au.bank.in).",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable}`}>
      <body className="font-sans antialiased">
        <PramanProvider>
          <AppShell>{children}</AppShell>
        </PramanProvider>
      </body>
    </html>
  );
}
