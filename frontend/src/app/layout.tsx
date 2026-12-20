import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Praman: attack surface, vulnerability and supply chain intelligence",
  description: "External attack surface, vulnerability and third-party risk for a bank",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" data-theme="dark">
      <body>{children}</body>
    </html>
  );
}
