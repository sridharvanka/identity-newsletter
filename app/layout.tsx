import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Identity Risk Brief",
  description: "Actionable identity vulnerability intelligence for security engineers"
};

export default function RootLayout({
  children
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
