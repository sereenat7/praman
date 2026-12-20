import { NextResponse } from "next/server";
import { currentUser, oidcConfig } from "@/lib/session";

export async function GET() {
  const user = await currentUser();
  if (!user) return NextResponse.json({ detail: "not signed in" }, { status: 401 });
  return NextResponse.json({ ...user, auth_mode: oidcConfig().mode });
}
