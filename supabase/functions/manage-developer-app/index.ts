import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, "Content-Type": "application/json" } });

async function driveAccessToken(admin: any) {
  const clientId = Deno.env.get("GOOGLE_CLIENT_ID");
  const clientSecret = Deno.env.get("GOOGLE_CLIENT_SECRET");
  if (!clientId || !clientSecret) throw new Error("إعدادات Google Drive غير مكتملة.");
  const { data: row, error } = await admin.from("google_drive_tokens").select("refresh_token").eq("id", 1).maybeSingle();
  if (error) throw error;
  if (!row?.refresh_token) throw new Error("لم يتم العثور على Google Drive refresh token.");
  const form = new URLSearchParams({ client_id: clientId, client_secret: clientSecret, refresh_token: row.refresh_token, grant_type: "refresh_token" });
  const response = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: form });
  const body = await response.json();
  if (!response.ok || !body.access_token) throw new Error("تعذر الحصول على صلاحية Google Drive.");
  return body.access_token as string;
}

function imagePath(url: string, base: string) {
  const marker = "/storage/v1/object/public/app-images/";
  const at = url.indexOf(marker);
  if (at < 0) throw new Error("رابط صورة غير صالح.");
  const path = decodeURIComponent(url.slice(at + marker.length).split("?")[0]);
  if (!path.startsWith(base + "/")) throw new Error("الصورة ليست داخل مجلد التطبيق الخاص بك.");
  return path;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  try {
    const url = Deno.env.get("SUPABASE_URL")!;
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY") || Deno.env.get("SUPABASE_PUBLISHABLE_KEY")!;
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) return json({ error: "يجب تسجيل الدخول." }, 401);
    const userClient = createClient(url, anonKey, { global: { headers: { Authorization: authHeader } } });
    const { data: authData, error: authError } = await userClient.auth.getUser();
    if (authError || !authData.user) return json({ error: "جلسة الدخول غير صالحة." }, 401);
    const userId = authData.user.id;
    const admin = createClient(url, serviceKey);
    const { data: profile, error: profileError } = await admin.from("profiles").select("role").eq("id", userId).maybeSingle();
    if (profileError) throw profileError;
    if (profile?.role !== "developer") return json({ error: "هذه العملية متاحة للمطور المعتمد فقط." }, 403);

    const body = await req.json();
    const appId = String(body.app_id || "");
    if (!appId) return json({ error: "معرف التطبيق مطلوب." }, 400);
    const { data: app, error: appError } = await admin.from("apps").select("id,developer_id,icon_url,screenshots").eq("id", appId).maybeSingle();
    if (appError) throw appError;
    if (!app || app.developer_id !== userId) return json({ error: "التطبيق غير موجود أو لا تملكه." }, 404);
    const folder = userId + "/" + appId;

    if (body.action === "update") {
      const name = String(body.name || "").trim();
      const category = String(body.category || "").trim();
      const description = String(body.description || "").trim();
      const appType = String(body.app_type || "app");
      const iconUrl = String(body.icon_url || app.icon_url || "");
      const screenshots = Array.isArray(body.screenshots) ? body.screenshots.map(String) : app.screenshots;
      if (!name || !category || !description || !["app", "game"].includes(appType)) return json({ error: "أكمل بيانات التطبيق بشكل صحيح." }, 400);
      if (!iconUrl || !Array.isArray(screenshots) || ![4, 8].includes(screenshots.length)) return json({ error: "يجب الاحتفاظ بأيقونة و4 أو 8 صور للتطبيق." }, 400);
      const keep = [iconUrl, ...screenshots].map((u) => imagePath(u, folder));
      const { error: updateError } = await admin.from("apps").update({ name, category, description, app_type: appType, icon_url: iconUrl, screenshots }).eq("id", appId).eq("developer_id", userId);
      if (updateError) throw updateError;
      const { data: files, error: listError } = await admin.storage.from("app-images").list(folder, { limit: 1000 });
      if (listError) throw listError;
      const oldPaths = (files || []).filter((f: any) => f.id).map((f: any) => folder + "/" + f.name).filter((p: string) => !keep.includes(p));
      if (oldPaths.length) {
        const { error } = await admin.storage.from("app-images").remove(oldPaths);
        if (error) throw new Error("تم حفظ البيانات لكن تعذر تنظيف الصور القديمة: " + error.message);
      }
      return json({ success: true, message: "تم حفظ تعديلات التطبيق وظهرت مباشرة." });
    }

    if (body.action === "delete") {
      const { data: versions, error: versionsError } = await admin.from("app_versions").select("id,package_path").eq("app_id", appId);
      if (versionsError) throw versionsError;
      const versionRows = versions || [];
      const driveIds = [...new Set(versionRows.map((v: any) => String(v.package_path || "")).filter((p: string) => p.startsWith("gdrive:")).map((p: string) => p.slice(7).trim()).filter(Boolean))];
      if (driveIds.length) {
        const token = await driveAccessToken(admin);
        for (const fileId of driveIds) {
          const response = await fetch("https://www.googleapis.com/drive/v3/files/" + encodeURIComponent(fileId) + "?supportsAllDrives=true", { method: "DELETE", headers: { Authorization: "Bearer " + token } });
          if (!response.ok && response.status !== 404) throw new Error("تعذر حذف ملف APK من Google Drive. لم نحذف سجل التطبيق.");
        }
      }
      const packagePaths = versionRows.map((v: any) => String(v.package_path || "")).filter((p: string) => p && !p.startsWith("gdrive:"));
      if (packagePaths.length) {
        const { error } = await admin.storage.from("app-packages").remove(packagePaths);
        if (error) throw new Error("تعذر حذف ملفات APK من التخزين: " + error.message);
      }
      const { data: images, error: imageListError } = await admin.storage.from("app-images").list(folder, { limit: 1000 });
      if (imageListError) throw imageListError;
      const imagePaths = (images || []).filter((f: any) => f.id).map((f: any) => folder + "/" + f.name);
      if (imagePaths.length) {
        const { error } = await admin.storage.from("app-images").remove(imagePaths);
        if (error) throw new Error("تعذر حذف صور التطبيق: " + error.message);
      }
      const versionIds = versionRows.map((v: any) => String(v.id));
      if (versionIds.length) {
        const { error } = await admin.from("scan_jobs").delete().in("version_id", versionIds);
        if (error) throw new Error("تعذر حذف مهام الفحص: " + error.message);
      }
      const { error: deleteError } = await admin.from("apps").delete().eq("id", appId).eq("developer_id", userId);
      if (deleteError) throw deleteError;
      return json({ success: true, message: "تم حذف التطبيق وإصداراته وملفاته." });
    }
    return json({ error: "عملية غير معروفة." }, 400);
  } catch (error) {
    console.error("manage-developer-app:", error);
    return json({ error: error instanceof Error ? error.message : "حدث خطأ أثناء تنفيذ العملية." }, 500);
  }
});
