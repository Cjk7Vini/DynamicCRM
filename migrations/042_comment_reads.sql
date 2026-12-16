-- 042: nieuwe opmerkingen bij een post opvallend tonen (rode 1 op de kaart en bij Content planning).
-- Per lezer wordt onthouden wanneer hij de opmerkingen van een post voor het laatst opende.
-- Nieuw = een opmerking van iemand anders die daarna is geplaatst.
-- reader_key: 'a:<account-ID>' (workspace-account) of 'u:<gebruiker-ID>' (platform-admin).
-- Bestaande data wordt niet aangeraakt. Zonder deze migratie werkt alles zoals voorheen.

CREATE TABLE IF NOT EXISTS marketing.content_comment_reads (
  reader_key    TEXT NOT NULL,
  workspace_id  INTEGER NOT NULL,
  post_id       INTEGER NOT NULL,
  last_read_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (reader_key, post_id)
);
CREATE INDEX IF NOT EXISTS content_comment_reads_post_idx ON marketing.content_comment_reads (post_id);

-- Terugdraaien (alleen als het echt nodig is):
-- DROP TABLE IF EXISTS marketing.content_comment_reads;
