-- DABIVO app media fields
-- Run this once in Supabase SQL Editor before using the updated developer upload form.

ALTER TABLE public.apps
  ADD COLUMN IF NOT EXISTS icon_url text,
  ADD COLUMN IF NOT EXISTS screenshots jsonb NOT NULL DEFAULT '[]'::jsonb;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'apps_screenshots_count_check'
      AND conrelid = 'public.apps'::regclass
  ) THEN
    ALTER TABLE public.apps
      ADD CONSTRAINT apps_screenshots_count_check
      CHECK (
        jsonb_typeof(screenshots) = 'array'
        AND jsonb_array_length(screenshots) IN (0, 4, 8)
      );
  END IF;
END $$;

NOTIFY pgrst, 'reload schema';

COMMENT ON COLUMN public.apps.icon_url IS 'Public URL of the developer-uploaded app icon stored in app-images.';
COMMENT ON COLUMN public.apps.screenshots IS 'JSON array containing 0, 4, or 8 public screenshot URLs stored in app-images.';
