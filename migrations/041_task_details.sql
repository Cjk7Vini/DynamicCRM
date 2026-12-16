-- 041: analyse bij een taak van de Campagne-assistent (agent).
-- De agent bewaart bij elke taak die hij maakt wat hij vond: uitleg, wat je moet doen, de cijfers
-- van dat moment en een lijstje "Controleer" (af te vinken). Gewone taken houden details leeg.
-- Bestaande taken worden niet aangeraakt. Zonder deze migratie werkt alles zoals voorheen
-- (de taak komt er dan zonder analyse).

ALTER TABLE marketing.client_items ADD COLUMN IF NOT EXISTS details JSONB;

-- Terugdraaien (alleen als het echt nodig is; de taken zelf blijven staan):
-- ALTER TABLE marketing.client_items DROP COLUMN IF EXISTS details;
