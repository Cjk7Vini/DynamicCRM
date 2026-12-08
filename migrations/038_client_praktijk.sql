-- 038: koppeling tussen een klant in de workspace en een praktijk in het CRM (public.praktijken.code).
-- Nodig voor de agent "Van advertentie tot lid" (Campagne-assistent, tabblad Leads): die zet de
-- uitgaven in Meta naast de leads, afspraken en leden van de praktijk in het CRM.
-- Alleen de superadmin kan de praktijkcode invullen; een praktijk kan maar aan één klant hangen.
-- Leeg (NULL) = niet gekoppeld. Bestaande data wordt niet aangeraakt.

ALTER TABLE marketing.clients ADD COLUMN IF NOT EXISTS praktijk_code TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS clients_praktijk_code_uniq ON marketing.clients (praktijk_code) WHERE praktijk_code IS NOT NULL;

-- Terugdraaien (alleen als het echt nodig is):
-- DROP INDEX IF EXISTS marketing.clients_praktijk_code_uniq;
-- ALTER TABLE marketing.clients DROP COLUMN IF EXISTS praktijk_code;
