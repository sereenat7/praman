import React from "react";

export default function RouteLoading() {
  return (
    <div className="space-y-5">
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#151323]">
        <div className="h-full w-1/3 animate-pulse rounded-full bg-gradient-to-r from-[#9B30FF] via-[#B44CFF] to-[#D946EF]" />
      </div>
      <div className="cyber-card rounded-2xl p-6">
        <div className="h-4 w-44 animate-pulse rounded bg-[#1C1830]" />
        <div className="mt-3 h-7 w-72 animate-pulse rounded bg-[#1C1830]" />
        <div className="mt-2 h-4 w-96 max-w-full animate-pulse rounded bg-[#10101D]" />
      </div>
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[0, 1, 2, 3].map((idx) => (
          <div key={idx} className="cyber-card h-28 animate-pulse rounded-2xl p-5" />
        ))}
      </div>
    </div>
  );
}
