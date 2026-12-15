import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const json = (body: Record<string, unknown>, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });

  if (req.method !== "POST") return json({ success: false, error: "Method not allowed" }, 405);

  try {
    const authHeader = req.headers.get("Authorization") || "";
    const token = authHeader.replace(/^Bearer\s+/i, "");
    if (!token) return json({ success: false, error: "Authentication required" }, 401);

    const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY") || Deno.env.get("SUPABASE_PUBLISHABLE_KEY")!;
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const githubToken = Deno.env.get("GITHUB_TOKEN");
    if (!githubToken) return json({ success: false, error: "Scanner trigger is not configured" }, 503);

    const authClient = createClient(supabaseUrl, anonKey);
    const { data: userData, error: authError } = await authClient.auth.getUser(token);
    if (authError || !userData.user) return json({ success: false, error: "Invalid session" }, 401);

    const admin = createClient(supabaseUrl, serviceKey);
    const { data: queuedJob, error: jobError } = await admin
      .from("scan_jobs")
      .select("id")
      .eq("user_id", userData.user.id)
      .eq("status", "queued")
      .order("created_at", { ascending: true })
      .limit(1)
      .maybeSingle();

    if (jobError) throw jobError;
    if (!queuedJob) return json({ success: true, triggered: false, message: "No queued scan job for this user" });

    const response = await fetch(
      "https://api.github.com/repos/dapyovip1-design/DABIVO/actions/workflows/dabivo-scanner.yml/dispatches",
      {
        method: "POST",
        headers: {
          "Accept": "application/vnd.github+json",
          "Authorization": `Bearer ${githubToken}`,
          "X-GitHub-Api-Version": "2022-11-28",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ref: "main" }),
      },
    );

    if (!response.ok) {
      const details = await response.text();
      console.error("GitHub dispatch failed:", response.status, details);
      return json({ success: false, error: "GitHub could not start the scanner", status: response.status }, 502);
    }

    return json({ success: true, triggered: true, job_id: queuedJob.id });
  } catch (error) {
    console.error("trigger-dabivo-scan error:", error);
    return json({ success: false, error: "Unable to start scanner" }, 500);
  }
});
