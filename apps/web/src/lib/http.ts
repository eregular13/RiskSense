import { NextResponse } from "next/server";
import { ZodError } from "zod";
import { AuthorizationError, ScopeError } from "@senseready/sensors";

export function jsonError(error: unknown) {
  if (error instanceof ZodError) {
    return NextResponse.json(
      { error: error.issues.map((issue) => issue.message).join("; "), name: "ZodError" },
      { status: 400 },
    );
  }
  const message = error instanceof Error ? error.message : String(error);
  const code =
    error instanceof ScopeError || error instanceof AuthorizationError ? 403 : 400;
  return NextResponse.json(
    { error: message, name: error instanceof Error ? error.name : "Error" },
    { status: code },
  );
}
