import { neon } from "@neondatabase/serverless";
import { timingSafeEqual } from "node:crypto";

function authorized(req) {
  const expected = process.env.NIDS_INGEST_TOKEN;
  const supplied = req.headers["x-nids-token"];
  if (!expected || typeof supplied !== "string") return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(supplied);
  return a.length === b.length && timingSafeEqual(a, b);
}

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  if (!authorized(req)) return res.status(401).json({ error: "Unauthorized" });

  const body = req.body || {};
  const validIp = (value) => typeof value === "string" &&
    value.split(".").length === 4 &&
    value.split(".").every((part) => /^\\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
  const allowedSeverity = ["low", "medium", "high", "critical"];
  const allowedProtocols = ["TCP", "UDP", "ICMP", "OTHER"];

  if (!validIp(body.source_ip) || !validIp(body.destination_ip) ||
      typeof body.event_type !== "string" || body.event_type.length > 80 ||
      typeof body.description !== "string" || body.description.length > 1000 ||
      !allowedSeverity.includes(body.severity) ||
      !allowedProtocols.includes(body.protocol)) {
    return res.status(400).json({ error: "Invalid event fields" });
  }

  if (!process.env.DATABASE_URL) {
    return res.status(500).json({ error: "DATABASE_URL is not configured" });
  }

  try {
    const sql = neon(process.env.DATABASE_URL);
    const rows = await sql`
      INSERT INTO security_events
        (source_ip, destination_ip, protocol, event_type, severity, description)
      VALUES
        (${body.source_ip}::inet, ${body.destination_ip}::inet,
         ${body.protocol}, ${body.event_type}, ${body.severity}, ${body.description})
      RETURNING id, detected_at
    `;

    let alert = null;
    if (["high", "critical"].includes(body.severity)) {
      const created = await sql`
        INSERT INTO alerts (event_id, title, severity, status)
        VALUES (${rows[0].id}, ${body.event_type}, ${body.severity}, 'open')
        RETURNING id, created_at
      `;
      alert = created[0];
    }

    return res.status(201).json({
      success: true,
      event_id: rows[0].id,
      detected_at: rows[0].detected_at,
      alert
    });
  } catch (error) {
    console.error("NIDS ingest error:", error);
    return res.status(500).json({ error: "Unable to store security event" });
  }
}
