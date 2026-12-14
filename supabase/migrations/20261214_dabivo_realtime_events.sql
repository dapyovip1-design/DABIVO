-- Enable Supabase Realtime for DABIVO review and notification events.
-- Safe to run more than once.
DO $$
DECLARE
  tbl text;
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_publication WHERE pubname = 'supabase_realtime'
  ) THEN
    RAISE NOTICE 'Publication supabase_realtime does not exist; skipping.';
    RETURN;
  END IF;

  FOREACH tbl IN ARRAY ARRAY[
    'developer_applications',
    'apps',
    'app_reviews'
  ]
  LOOP
    IF to_regclass('public.' || tbl) IS NOT NULL
       AND NOT EXISTS (
         SELECT 1
         FROM pg_publication_tables
         WHERE pubname = 'supabase_realtime'
           AND schemaname = 'public'
           AND tablename = tbl
       )
    THEN
      EXECUTE format('ALTER PUBLICATION supabase_realtime ADD TABLE public.%I', tbl);
    END IF;
  END LOOP;
END
$$;
