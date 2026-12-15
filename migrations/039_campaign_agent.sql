-- 039: automatische Campagne-assistent (agent), eerst als proef bij één klant.
-- Per klant een schakelaar (agent_enabled, standaard uit). Alleen klanten met agent_enabled = true
-- worden elke ochtend door de agent nagekeken. Later komt er een schakelaar in de workspace.
-- agent_runs: één regel per klant per dag (de agent draait hoogstens één keer per dag).
-- agent_todos: welke taak de agent voor welk punt maakte, zodat hij geen dubbele taken maakt.
-- Bestaande data wordt niet aangeraakt.

ALTER TABLE marketing.clients ADD COLUMN IF NOT EXISTS agent_enabled BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS marketing.agent_runs (
  id            BIGSERIAL PRIMARY KEY,
  workspace_id  INTEGER NOT NULL,
  client_id     INTEGER NOT NULL,
  run_day       DATE NOT NULL,
  started_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  result        JSONB,
  UNIQUE (client_id, run_day)
);

CREATE TABLE IF NOT EXISTS marketing.agent_todos (
  id            BIGSERIAL PRIMARY KEY,
  workspace_id  INTEGER NOT NULL,
  client_id     INTEGER NOT NULL,
  signal_key    TEXT NOT NULL,
  item_id       BIGINT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS agent_todos_client_key_idx ON marketing.agent_todos (client_id, signal_key);

-- Proef: alleen SMC Tilburg aanzetten (los draaien, na de migratie):
-- UPDATE marketing.clients SET agent_enabled = TRUE WHERE id = 12 AND name = 'SMC Tilburg';

-- Terugdraaien (alleen als het echt nodig is; de taken die de agent maakte blijven in de agenda staan):
-- DROP TABLE IF EXISTS marketing.agent_todos;
-- DROP TABLE IF EXISTS marketing.agent_runs;
-- ALTER TABLE marketing.clients DROP COLUMN IF EXISTS agent_enabled;
