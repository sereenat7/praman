import React from "react";

const STARS = [
  { top: "6%", left: "18%", size: 2, delay: "0s" },
  { top: "11%", left: "44%", size: 1.5, delay: "1.1s" },
  { top: "8%", left: "73%", size: 2, delay: "2.3s" },
  { top: "16%", left: "88%", size: 1.5, delay: "0.7s" },
  { top: "24%", left: "31%", size: 1.5, delay: "1.9s" },
  { top: "29%", left: "62%", size: 2, delay: "3.1s" },
  { top: "38%", left: "91%", size: 1.5, delay: "1.5s" },
  { top: "52%", left: "14%", size: 1.5, delay: "2.6s" },
  { top: "64%", left: "79%", size: 2, delay: "0.4s" },
  { top: "77%", left: "36%", size: 1.5, delay: "2.1s" },
  { top: "86%", left: "68%", size: 1.5, delay: "1.2s" },
  { top: "91%", left: "22%", size: 2, delay: "2.9s" },
];

export function CyberBackdrop() {
  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-0 overflow-hidden bg-[#080810]">
      {/* Faint structural grid */}
      <div className="cyber-grid-bg absolute inset-0 opacity-35" />

      {/* Ambient radial purple / magenta glow */}
      <div
        className="absolute -top-40 right-[-10%] h-[520px] w-[520px] rounded-full blur-[130px]"
        style={{ background: "radial-gradient(circle, rgba(155,48,255,0.22) 0%, rgba(8,8,16,0) 70%)" }}
      />
      <div
        className="absolute bottom-[-180px] left-[12%] h-[460px] w-[460px] rounded-full blur-[130px]"
        style={{ background: "radial-gradient(circle, rgba(217,70,239,0.14) 0%, rgba(8,8,16,0) 72%)" }}
      />

      {/* Subtle star-like particles */}
      {STARS.map((star, idx) => (
        <span
          key={idx}
          className="animate-star absolute rounded-full bg-[#C4A5FF]"
          style={{
            top: star.top,
            left: star.left,
            width: `${star.size}px`,
            height: `${star.size}px`,
            animationDelay: star.delay,
            boxShadow: "0 0 8px rgba(180, 76, 255, 0.7)",
          }}
        />
      ))}
    </div>
  );
}
