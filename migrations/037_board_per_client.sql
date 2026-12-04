-- 037: kolommen en labels van het contentplanningbord per klant.
-- client_id leeg (NULL) = gedeeld: staat op het bord van alle klanten van de werkplek.
-- Dat is precies hoe alle bestaande kolommen en labels nu werken; die blijven dus ongewijzigd.
-- client_id gevuld = alleen op het bord van die klant (nieuwe kolommen en labels, en de Trello-import).
-- Bestaande data wordt niet aangeraakt.

ALTER TABLE marketing.content_columns ADD COLUMN IF NOT EXISTS client_id INTEGER;
ALTER TABLE marketing.content_labels  ADD COLUMN IF NOT EXISTS client_id INTEGER;

CREATE INDEX IF NOT EXISTS content_columns_ws_client_idx ON marketing.content_columns (workspace_id, client_id);
CREATE INDEX IF NOT EXISTS content_labels_ws_client_idx  ON marketing.content_labels  (workspace_id, client_id);

-- Terugdraaien (alleen als het echt nodig is; kolommen en labels van één klant worden dan weer gedeeld):
-- DROP INDEX IF EXISTS marketing.content_columns_ws_client_idx;
-- DROP INDEX IF EXISTS marketing.content_labels_ws_client_idx;
-- ALTER TABLE marketing.content_columns DROP COLUMN IF EXISTS client_id;
-- ALTER TABLE marketing.content_labels  DROP COLUMN IF EXISTS client_id;
