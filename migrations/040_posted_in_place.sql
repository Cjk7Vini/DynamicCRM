-- 040: een geplaatste post blijft in de kolom waar hij stond (met het label "Gepost").
-- Bij het plaatsen wordt status 'published'; de kolom waar de kaart stond gaat nu eerst naar
-- board_col. Het bord toont een geplaatste post in die kolom in plaats van in een aparte kolom
-- "Gepost". Leeg (NULL) = onbekend: dan de oude werking (weekkolom of de kolom "Gepost").
-- Bestaande data wordt niet aangeraakt.

ALTER TABLE marketing.content_posts ADD COLUMN IF NOT EXISTS board_col TEXT;

-- Optioneel, los te draaien: oude geplaatste posts terugzetten in de kolom waar ze het laatst naartoe
-- zijn versleept (uit het activiteitenlog). Posts die nooit versleept zijn, blijven zoals nu.
-- UPDATE marketing.content_posts p SET board_col = a.detail
--   FROM (SELECT DISTINCT ON (post_id) post_id, detail FROM marketing.content_post_activity
--          WHERE action = 'moved' AND detail IS NOT NULL AND detail <> 'published'
--          ORDER BY post_id, created_at DESC) a
--  WHERE p.id = a.post_id AND p.status = 'published' AND p.board_col IS NULL;

-- Terugdraaien (alleen als het echt nodig is; geplaatste posts staan dan weer in de kolom "Gepost"):
-- ALTER TABLE marketing.content_posts DROP COLUMN IF EXISTS board_col;
