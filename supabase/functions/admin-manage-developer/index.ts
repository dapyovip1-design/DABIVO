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

async function removeAppFiles(admin: any, app: any, driveToken: string | null) {
  const { data: versions, error: versionsError } = await admin.from("app_versions").select("id,package_path").eq("app_id", app.id);
  if (versionsError) throw versionsError;
  const rows = versions || [];
  const driveIds = [...new Set(rows.map((v: any) => String(v.package_path || "")).filter((p: string) => p.startsWith("gdrive:")).map((p: string) => p.slice(7).trim()).filter(Boolean))];
  for (const fileId of driveIds) {
    if (!driveToken) throw new Error("تعذر تجهيز صلاحية Google Drive.");
    const response = await fetch("https://www.googleapis.com/drive/v3/files/" + encodeURIComponent(fileId) + "?supportsAllDrives=true", { method: "DELETE", headers: { Authorization: "Bearer " + driveToken } });
    if (!response.ok && response.status !== 404) throw new Error("تعذر حذف أحد ملفات APK من Google Drive. لم يكتمل الحذف.");
  }
  const packagePaths = rows.map((v: any) => String(v.package_path || "")).filter((p: string) => p && !p.startsWith("gdrive:"));
  if (packagePaths.length) {
    const { error } = await admin.storage.from("app-packages").remove(packagePaths);
    if (error) throw new Error("تعذر حذف ملفات APK: " + error.message);
  }
  const folder = String(app.developer_id) + "/" + String(app.id);
  const { data: images, error: imageError } = await admin.storage.from("app-images").list(folder, { limit: 1000 });
  if (imageError) throw imageError;
  const imagePaths = (images || []).filter((f: any) => f.name && f.id).map((f: any) => folder + "/" + f.name);
  if (imagePaths.length) {
    const { error } = await admin.storage.from("app-images").remove(imagePaths);
    if (error) throw new Error("تعذر حذف صور التطبيق: " + error.message);
  }
  const versionIds = rows.map((v: any) => String(v.id));
  if (versionIds.length) {
    const { error } = await admin.from("scan_jobs").delete().in("version_id", versionIds);
    if (error) throw new Error("تعذر حذف مهام فحص التطبيق: " + error.message);
  }
  const { error: deleteError } = await admin.from("apps").delete().eq("id", app.id);
  if (deleteError) throw deleteError;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  try {
    const url = Deno.env.get("SUPABASE_URL")!;
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY") || Deno.env.get("SUPABASE_PUBLISHABLE_KEY")!;
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) return json({ error: "يجب تسجيل الدخول كإدارة." }, 401);
    const userClient = createClient(url, anonKey, { global: { headers: { Authorization: authHeader } } });
    const { data: authData, error: authError } = await userClient.auth.getUser();
    if (authError || !authData.user) return json({ error: "جلسة الدخول غير صالحة." }, 401);
    const admin = createClient(url, serviceKey);
    const { data: actor, error: actorError } = await admin.from("profiles").select("role").eq("id", authData.user.id).maybeSingle();
    if (actorError) throw actorError;
    if (actor?.role !== "admin") return json({ error: "هذه العملية متاحة للإدارة فقط." }, 403);

    const body = await req.json();
    const action = String(body.action || "");
    const appId = String(body.app_id || "");
    const developerId = String(body.developer_id || "");
    if (!["delete_app", "delete_developer"].includes(action)) return json({ error: "عملية غير معروفة." }, 400);
    if (action === "delete_app" && !appId) return json({ error: "معرف التطبيق مطلوب." }, 400);
    if (action === "delete_developer" && !developerId) return json({ error: "معرف المطور مطلوب." }, 400);

    let apps: any[] = [];
    let developer: any = null;
    if (action === "delete_app") {
      const { data, error } = await admin.from("apps").select("id,developer_id,name").eq("id", appId).maybeSingle();
      if (error) throw error;
      if (!data) return json({ error: "التطبيق غير موجود." }, 404);
      apps = [data];
    } else {
      if (developerId === authData.user.id) return json({ error: "لا يمكن للإدارة حذف حسابها من هذه العملية." }, 400);
      const { data, error } = await admin.from("profiles").select("id,role").eq("id", developerId).maybeSingle();
      if (error) throw error;
      if (!data || data.role !== "developer") return json({ error: "الحساب المطلوب ليس مطورًا معتمدًا أو لم يعد موجودًا." }, 404);
      developer = data;
      const { data: ownedApps, error: appsError } = await admin.from("apps").select("id,developer_id,name").eq("developer_id", developerId);
      if (appsError) throw appsError;
      apps = ownedApps || [];
    }

    const allVersions: any[] = [];
    if (apps.length) {
      const { data, error } = await admin.from("app_versions").select("package_path").in("app_id", apps.map((a: any) => a.id));
      if (error) throw error;
      allVersions.push(...(data || []));
    }
    const hasDriveFiles = allVersions.some(v => String(v.package_path || "").startsWith("gdrive:"));
    const driveToken = hasDriveFiles ? await driveAccessToken(admin) : null;

    for (const app of apps) await removeAppFiles(admin, app, driveToken);

    if (action === "delete_developer") {
      const avatarFolder = developerId + "/developer-avatar";
      const { data: avatarFiles, error: avatarListError } = await admin.storage.from("app-images").list(avatarFolder, { limit: 1000 });
      if (avatarListError) throw avatarListError;
      const avatarPaths = (avatarFiles || []).filter((f: any) => f.name && f.id).map((f: any) => avatarFolder + "/" + f.name);
      if (avatarPaths.length) {
        const { error } = await admin.storage.from("app-images").remove(avatarPaths);
        if (error) throw new Error("تعذر حذف صورة المطوّر: " + error.message);
      }
    }

    if (action === "delete_app") {
      return json({ success: true, message: "تم حذف التطبيق المنشور وجميع إصداراته وملفاته." });
    }

    // Remove the developer application record before deleting the Auth user.
    const { error: requestDeleteError } = await admin.from("developer_applications").delete().eq("user_id", developerId);
    if (requestDeleteError) throw requestDeleteError;

    // Auth deletion is last; Supabase foreign-key cascades remove the linked profile and user-owned rows.
    const { error: authDeleteError } = await admin.auth.admin.deleteUser(developerId);
    if (authDeleteError) throw authDeleteError;

    return json({ success: true, message: "تم حذف حساب المطور نهائيًا وتطبيقاته وملفاته." });
  } catch (error) {
    console.error("admin-manage-developer:", error);
    return json({ error: error instanceof Error ? error.message : "حدث خطأ أثناء تنفيذ العملية." }, 500);
  }
});
