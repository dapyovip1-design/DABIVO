import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "https://dabivo.vercel.app",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, "Content-Type": "application/json" } });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  try {
    const url = Deno.env.get("SUPABASE_URL")!;
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY")!;
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) return json({ error: "يجب تسجيل الدخول." }, 401);

    const userClient = createClient(url, anonKey, { global: { headers: { Authorization: authHeader } } });
    const { data: authData, error: authError } = await userClient.auth.getUser();
    if (authError || !authData.user) return json({ error: "جلسة الدخول غير صالحة." }, 401);
    const userId = authData.user.id;

    const admin = createClient(url, serviceKey);
    const { data: profile, error: profileError } = await admin.from("profiles")
      .select("role").eq("id", userId).maybeSingle();
    if (profileError) throw profileError;
    if (profile?.role !== "developer") return json({ error: "هذا الحساب ليس حساب مطور." }, 403);

    const { data: apps, error: appsError } = await admin.from("apps")
      .select("id,icon_url,screenshots").eq("developer_id", userId);
    if (appsError) throw appsError;
    const appIds = (apps || []).map((a: any) => a.id);
    let versions: any[] = [];
    if (appIds.length) {
      const { data, error } = await admin.from("app_versions")
        .select("id,app_id,package_path").in("app_id", appIds);
      if (error) throw error;
      versions = data || [];
    }

    // Prepare Google Drive authorization only if this developer has Drive-backed APKs.
    const driveIds = [...new Set(versions.map(v => String(v.package_path || ""))
      .filter(p => p.startsWith("gdrive:"))
      .map(p => p.slice(7).trim()).filter(Boolean))];
    if (driveIds.length) {
      const clientId = Deno.env.get("GOOGLE_CLIENT_ID");
      const clientSecret = Deno.env.get("GOOGLE_CLIENT_SECRET");
      if (!clientId || !clientSecret) throw new Error("إعدادات Google Drive غير مكتملة في Supabase Secrets.");
      const { data: tokenRow, error: tokenError } = await admin.from("google_drive_tokens")
        .select("refresh_token").eq("id", 1).maybeSingle();
      if (tokenError) throw tokenError;
      if (!tokenRow?.refresh_token) throw new Error("لم يتم العثور على Google Drive refresh token.");
      const form = new URLSearchParams({
        client_id: clientId, client_secret: clientSecret,
        refresh_token: tokenRow.refresh_token, grant_type: "refresh_token",
      });
      const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: form,
      });
      const tokenBody = await tokenResponse.json();
      if (!tokenResponse.ok || !tokenBody.access_token) throw new Error("تعذر الاتصال بـ Google Drive للحصول على صلاحية الحذف.");
      for (const fileId of driveIds) {
        const response = await fetch("https://www.googleapis.com/drive/v3/files/" + encodeURIComponent(fileId) + "?supportsAllDrives=true", {
          method: "DELETE", headers: { Authorization: "Bearer " + tokenBody.access_token },
        });
        if (!response.ok && response.status !== 404) {
          throw new Error("تعذر حذف أحد ملفات APK من Google Drive. لم يتم حذف سجلات التطبيقات.");
        }
      }
    }

    // Remove APKs stored in Supabase Storage.
    const packagePaths = versions.map(v => String(v.package_path || "")).filter(p => p && !p.startsWith("gdrive:"));
    if (packagePaths.length) {
      const { error } = await admin.storage.from("app-packages").remove(packagePaths);
      if (error) throw new Error("تعذر حذف ملفات APK من التخزين: " + error.message);
    }

    // Remove all image objects under each app's user/app folder.
    for (const app of (apps || [])) {
      const folder = userId + "/" + app.id;
      const { data: files, error: listError } = await admin.storage.from("app-images").list(folder, {
        limit: 1000,
      });
      if (listError) throw new Error("تعذر قراءة صور التطبيق: " + listError.message);
      const paths = (files || []).filter((f: any) => f.name && f.id)
        .map((f: any) => folder + "/" + f.name);
      if (paths.length) {
        const { error } = await admin.storage.from("app-images").remove(paths);
        if (error) throw new Error("تعذر حذف صور التطبيق: " + error.message);
      }
    }

    // The existing RPC performs the relational cleanup and keeps the login account.
    const { error: deleteError } = await userClient.rpc("delete_developer_account");
    if (deleteError) throw deleteError;

    return json({ success: true, message: "تم حذف ملفات التطبيقات وبيانات المطور، مع الاحتفاظ بحساب تسجيل الدخول." });
  } catch (error) {
    console.error("delete-developer-account:", error);
    return json({ error: error instanceof Error ? error.message : "حدث خطأ أثناء الحذف." }, 500);
  }
});
