import world from "world-atlas/countries-50m.json";

export const dynamic = "force-static";

export function GET() {
  return Response.json(world);
}
