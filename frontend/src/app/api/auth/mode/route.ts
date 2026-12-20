import { NextResponse } from "next/server";
import { oidcConfig } from "@/lib/session";

export async function GET() {
  return NextResponse.json({ mode: oidcConfig().mode });
}
