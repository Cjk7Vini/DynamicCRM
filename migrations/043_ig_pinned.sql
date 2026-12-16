-- 043: vastgezette posts in Visuals (Content planning).
-- Instagram geeft via de API niet door welke posts bovenaan het profiel vastgezet zijn. Het team
-- geeft ze daarom zelf aan (hoogstens 3, de ID's van de Instagram-posts). Visuals toont ze dan
-- bovenaan, met de geplande posts eronder, net als op het profiel.
-- Bestaande data wordt niet aangeraakt. Zonder deze migratie werkt Visuals zoals voorheen.

ALTER TABLE marketing.clients ADD COLUMN IF NOT EXISTS ig_pinned_media TEXT[];

-- Terugdraaien (alleen als het echt nodig is):
-- ALTER TABLE marketing.clients DROP COLUMN IF EXISTS ig_pinned_media;
