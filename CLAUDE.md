# DynamicCRM: werkafspraken en vaste kennis

Dit bestand wordt in elke sessie ingelezen. Houd het actueel.

## Werkwijze (afspraken met de eigenaar)
- Eerst onderzoeken en meten, dan pas bouwen. Niet gokken, niet "even proberen" op productie.
- Niets ongevraagd aanpassen en doorpushen. Bij twijfel eerst vragen.
- Data die al klopt niet aanraken.
- Bij risicovolle wijzigingen: de terugvaloptie (kill switch of terugdraai-SQL) direct klaar hebben.
- Alle teksten in het Nederlands, zonder em-dashes.
- Controle voor elke push: `node --check`, de inline scripts parsen (`new Function`), grep op em-dashes, en een test met stubs voor de gewijzigde logica.
- Openstaande problemen staan in `PROBLEMEN.md`, elk met een volgende stap en een controle. Is een probleem opgelost, haal het daar weg en zet de les (oorzaak, oplossing, hoe herkennen) in `KENNISBANK.md`.
- Migraties staan in `migrations/NNN_*.sql` en worden door de eigenaar zelf in Neon gedraaid. Code moet ook werken zolang een migratie nog niet gedraaid is.

## Structuur
- `src/marketing/router.js`: de Marketing Studio (workspace), schema `marketing.*`, routes `/api/mkt/*`, sessie `req.session.mkt`.
- `public/workspace.html`: de workspace-app (één inline script).
- `public/create-user.html`: het beheer (dashboard-gebruikers en tab Marketing).
- "Workspace" is iets anders dan "dashboard". Het dashboard is het churn-dashboard in `src/server.js`.

## Meta-koppelingen (Instagram en Facebook)
Zie ook `KENNISBANK.md` (opgeloste problemen met Meta, grenzen van de API, wat volgens de voorwaarden mag) en `PROBLEMEN.md` (wat nog open staat).

Er zijn twee routes voor de Instagram-cijfers:
1. **Facebook-route (de hoofdkoppeling):** een Facebook-token met een Instagram-account-ID, via graph.facebook.com. Dit is de standaard, en de enige route voor advertenties en de pagina.
2. **Instagram-login:** een token via graph.instagram.com, per klant (`ig_login_token`). Dit is een terugval voor klanten zonder Facebook-route.

De keuze zit op één plek: `pickIgRoute(creds)` in `router.js`. Die wordt gebruikt door de rapportage (meta-insights), de AI-analyses en de debug-pagina's.
- Een Facebook-token met een Instagram-ID (van de klant of van de werkplek) geeft de Facebook-route.
- **Uitzondering:** werkt de Facebook-route niet voor het Instagram-account, en is de Instagram-login van hetzelfde Instagram-account, dan wordt de Instagram-login gebruikt.
- Een Instagram-login van een ander account wordt nooit gebruikt als er een Facebook-route is.

### Klantsituaties
- **Fleur's Marketingagency** (klant "Fleurs Marketing Agency"): gekoppeld via Facebook (Business Suite), met het werkplek-Instagram 17841466806875640. Dit is de referentie voor 1 op 1 met de Instagram-app.
- **Serac** (klant 13, werkplek Dynamic Health Consultancy). **TIJDELIJK, alleen zolang de Meta-app in testmodus staat. Na het live gaan deze regels verwijderen.** Serac is via het bedrijfsportfolio aan Dynamic gekoppeld, maar alleen voor Facebook (pagina 201507526585686). De advertenties lopen via het advertentieaccount van Dynamic (act_716966690997314). Het Instagram-account (17841403209406746, @serac.fitness) kon in testmodus niet mee in de rechten van het portfolio. Daarom loopt Instagram nu via een losse Instagram-login als Instagram-tester. Het Facebook-token van Serac is op 20-10-2026 verlopen (kortlevend token, nooit verlengd): opnieuw koppelen.
- **Eis voor het live gaan:** elke klant moet direct werken via de standaardroute (Facebook-route via het bedrijfsportfolio, inclusief Instagram), zonder uitzonderingen, testers of losse logins. De terugval in `pickIgRoute` is een vangnet en mag niet nodig zijn.
- Het Facebook-token van een klant nooit leegmaken als er een advertentieaccount of pagina aan hangt.

### App review en live gaan
- Zolang de Meta-app in ontwikkelmodus staat, moet elke gebruiker een app-rol hebben (tester, ontwikkelaar of beheerder). Meta vereist sinds november 2026 een Meta-ontwikkelaarsaccount, ook voor testers ("A Facebook Developer Account is required to be added to an app"). Werkwijze:
  1. De persoon registreert zich gratis op developers.facebook.com (Get started, telefoon bevestigen).
  2. De persoon stuurt de Facebook-gebruikersnaam of het numerieke Facebook-ID uit de profiel-URL.
  3. Toevoegen als Tester met die gebruikersnaam of dat ID, niet op naam (op naam zoeken geeft geen keuzelijst meer en leidt tot "does not resolve to a valid user ID").
  4. De persoon accepteert op developers.facebook.com/requests.
- Instagram-testers (Instagram-login) zijn een aparte rol. Accepteren gaat op instagram.com in de browser (niet in de app): Instellingen, Apps en websites, Testeruitnodigingen. Het account moet een zakelijk of creator-account zijn.
- Na de app review: controleren dat alle klanten via de Facebook-route lopen, het delen via het bedrijfsportfolio of een partnertoewijzing werkt, en tokens automatisch worden ververst (`/api/mkt/cron/refresh-meta-tokens`).

### Publiceren
- Publiceren naar Instagram ("Nu publiceren", carrousel en de planner) gebruikt dezelfde routekeuze als de rapportage (`igPublishRoute`, op basis van `pickIgRoute`): Facebook-route met `instagram_content_publish`, of bij alleen "Koppel via Instagram" graph.instagram.com met `instagram_business_content_publish`.
- Publiceren naar een Facebook-pagina vraagt altijd een Facebook-koppeling (`pages_manage_posts`). Foto via `/photos`, video via graph-video `/videos` (`file_url`), alleen tekst via `/feed`. Faalt het pagina-token, dan staat de reden in de foutmelding (`[pagina-token: ...]`).
- Naar beide tegelijk ("Instagram en Facebook", `publish_channel='both'`, migratie 032): per kanaal `ig_published_at` / `fb_published_at`. Een nieuwe poging plaatst alleen het kanaal dat nog niet gelukt is, nooit dubbel. "Nu publiceren" controleert eerst koppeling, bestand en pagina en plaatst pas daarna. Zonder migratie of met `MKT_PUBLISH_BOTH=0`: oude werking, de keuze is weg en de planner laat posts met 'both' liggen.
- Het publiceervenster (Nu publiceren, Opslaan en publiceren) neemt het kanaal van de post over (`publish_channel`; story altijd Instagram). Tot november 2026 stond het altijd op Instagram, waardoor een post op "Instagram en Facebook" alleen op Instagram kwam. Ook bij één kanaal wordt een post die daar al staat (`ig_published_at` / `fb_published_at`) niet nog eens geplaatst; de melding zegt wanneer hij geplaatst is.
- Opslaan van een post met automatisch publiceren zet een al geplaatste post niet meer terug (dat gaf dubbele posts). Alleen een bewust nieuwe tijd in de toekomst plant opnieuw in. Oude werking: `MKT_AUTOPUB_OLD_RESET=1`.
- Controle vooraf (alleen lezen): `GET /api/mkt/clients/:id/posts/readiness` geeft per geplande automatische post `klaar`, `niet_klaar` (met redenen) of `onbekend` (rechten niet te controleren). Controleert koppeling, publiceerrecht (`me/permissions`, 5 minuten onthouden), account of pagina, beeld, verlopen token en 5 mislukte pogingen. De workspace vult de labels achteraf in (`data-rdy`), zonder het bord opnieuw op te bouwen.
- Type post bij het plaatsen (planner en Nu publiceren): bericht = beeld met tekst, reel = video (REELS), story = `media_type=STORIES` zonder tekst (alleen Instagram), carrousel = `publishCarouselToInstagram` met minimaal 2 bestanden (alleen Instagram). Een story of carrousel naar Facebook wordt geweigerd met een duidelijke fout, er wordt dan niets geplaatst. Terugval naar de oude werking: `MKT_SCHED_TYPES=0`.
- Omslag bij een Reel (migratie 033, `content_posts.reel_cover_asset_id`): een afbeelding uit Content van dezelfde klant, meegestuurd als `cover_url` bij Instagram (planner en Nu publiceren). Facebook kiest zelf een beeld uit de video. Zonder migratie verschijnt het veld niet en werkt alles zoals voorheen. De omslag gaat altijd als JPEG van max 1080 breed (`coverJpegUrl`, transformatie in de link van de beeldopslag). Weigert Instagram de Reel met omslag, dan wordt hij meteen opnieuw geplaatst zonder omslag; de reden komt als waarschuwing terug (Nu publiceren) of in `publish_error` bij een geplaatste post (planner, getoond als "Let op").
- Nooit dubbel plaatsen door de planner (migratie 034, `content_posts.publish_state`): de planner eist een post eerst op in de database (twee servers kunnen dezelfde post niet tegelijk pakken), legt vlak voor het echte plaatsen het kanaal en de Instagram-container vast, en zoekt na een afgebroken poging (herstart, deploy) uit of de post er al staat: Instagram via de status van de container (`PUBLISHED`), Facebook kan dat niet terugmelden en wordt dan gestopt met een melding (nooit blind opnieuw). Een post die korter dan 10 minuten "bezig" staat wordt overgeslagen. Geeft `media_publish` een fout terwijl de post er wel staat, dan telt dat als gelukt. Zonder migratie: oude werking. Uitzetten: `MKT_PUBLISH_GUARD=0`.
- Story-reeks (type `storyreeks`, migratie 036, kolom `content_posts.story_done`): meerdere stories na elkaar vanuit één post, alleen Instagram, 2 tot 10 bestanden (`carousel_asset_ids`, in volgorde, max `STORY_SERIES_MAX`). Planner en Nu publiceren plaatsen de stories een voor een (`publishStorySeries`) en slaan na elke story de voortgang op; een nieuwe poging gaat verder waar het gebleven was, nooit dubbel. Vóór elke story staat in `publish_state` welke het is (`series_index`); na een herstart wordt via de container gekeken of die story er al staat. Lukt het opslaan van de voortgang niet, dan stopt de reeks en blijft de markering staan. Vooraf wordt de dagelijkse grens van Instagram opgevraagd (`content_publishing_limit`, 50 per 24 uur, elke story telt): past de rest niet, dan wordt niets geplaatst. Is de grens niet op te vragen, dan wordt niet geblokkeerd. Een reeks op 'beide' gaat alleen naar Instagram; op Facebook wordt geweigerd. Opnieuw inplannen met een nieuwe tijd begint weer bij story 1. In het postvenster verdwijnen bij een reeks de tekstblokken en "Schrijf met AI" (al ingetypte tekst blijft bewaard en komt terug bij een ander type) en staat het kanaal vast op Instagram. Vereist migratie 034 en 036; zonder (of met `MKT_STORY_SERIES=0`, of `MKT_SCHED_TYPES=0`, of `MKT_PUBLISH_GUARD=0`) verdwijnt de keuze en laat de planner reeksen liggen.
- Instagram "nog niet klaar" (code 9007, subcode 2207027): ook bij een foto wacht de workspace tot de container klaar is (`igWaitContainer`, max ~30 s) en plaatst daarna via `igMediaPublish`: staat hij er na een fout toch op, dan gelukt; bij "nog niet klaar" 5 seconden wachten en opnieuw (max 4 pogingen), nooit dubbel. Geldt voor Nu publiceren, de planner, carrousel en story-reeks. Oude werking: `MKT_IG_WAIT_READY=0`.
- `friendlyPublishError` herkent alleen code 10 zelf als rechtenfout (voorheen ook 100, 190 enzovoort, wat misleidende meldingen gaf).
- Rechten van een koppeling meten: `/api/mkt/meta/assets-debug` (werkplek-token van de gekozen werkplek). Een recht met status "declined" vraagt Facebook alleen opnieuw dankzij `auth_type=rerequest`.
- De knop "Koppel met Facebook" vraagt de rechten uit `META_LOGIN_SCOPES` (Render) met `auth_type=rerequest`, zodat eerder overgeslagen rechten opnieuw gevraagd worden. Het scherm na het koppelen toont per recht of het verleend is.

### Advertentiecijfers (Marketing API)
- Meta geeft standaard maar 25 regels per pagina. Lijsten en insights altijd met `graphGetAll` ophalen (volgt `paging.next`), nooit met een losse `graphGet`, anders vallen campagnes, ad sets of advertenties stil weg.
- Ad sets en advertenties zonder cijfers in de gekozen periode (meestal gepauzeerd) krijgen hun totaal sinds start in een apart veld `lifetime`. Dat telt nooit mee in de periodetotalen; de weergave toont het gedempt met "totaal sinds start".

### Gemeten definities (1 op 1 met de Instagram-app)
- "Afgelopen 30 dagen" = 30 volle dagen tot en met gisteren (Amsterdamse dagen). Meta accepteert maximaal 30 dagen per `total_value`-aanvraag, daarom in stukken knippen. Let op de zomertijd: 30 volle dagen kan 721 uur zijn.
- Netto volgers = `follows_and_unfollows` met breakdown `follow_type`: FOLLOWER min NON_FOLLOWER.
- Leeftijd = `follower_demographics` met breakdown `age,gender`, zonder gender U.
- `online_followers`: de uren staan in Pacific-tijd, per dag omrekenen naar Amsterdam.
- Interacties per contenttype: Meta telt gedeeld dubbel. Totaal min gedeeld = de som van de chips in de app. Kill switch: `MKT_FIX_SHARES_DOUBLE=0`. Het extra stukje in "Alles" van de app is niet via de API beschikbaar.
- `website_clicks` is vervallen. Klikken op de bio-link = de som per feedpost van `profile_activity` BIO_LINK_CLICKED.
- Correctieregels alleen als ze bewezen zijn door meting, nooit als schatting.
- Meten via de debug-pagina's (eigenaar of manager): `/api/mkt/debug-insights?client=<id>` en `/api/mkt/debug-profile-views?client=<id>`.

## Content planning
- Het bord werkt zoals Trello: de kolommen (bijv. Ideeen, Week 1, Week 2) zijn de `status` van een post, en je verplaatst een kaart door te slepen. Het veld "Status" staat bewust verborgen in het postvenster (op verzoek van Fleur, november 2026); de status zelf geef je aan met labels. Het verborgen veld houdt de kolom van een bestaande post ongewijzigd en zet een nieuwe post in de eerste kolom.
- Nieuwe labels: naam plus een kleur uit een raster (`LABEL_PALETTE`) of een eigen kleur.
- Kolommen en labels per klant (migratie 037, `client_id` op `content_columns` en `content_labels`): leeg = gedeeld (op het bord van alle klanten van de werkplek; alle kolommen en labels van vóór december 2026), gevuld = alleen op het bord van die klant. Een klantbord toont de gedeelde plus die van de klant (`boardClient`, `boardScopeWhere`; workspace stuurt `?client=` mee). Een nieuwe kolom of een nieuw label hoort bij de klant waar je hem maakt; het venster zegt dat erbij, en bij een gedeelde kolom of een gedeeld label dat wijzigen of verwijderen voor alle klanten geldt. Een klant-login krijgt altijd alleen zijn eigen bord. Een post kan alleen een gedeelde kolom of label of die van zijn eigen klant krijgen (`isValidPostStatus` met klant, labels gefilterd). Van de gedeelde kolommen blijft er altijd minstens één. Zonder migratie: oude werking (alles gedeeld). Uitzetten: `MKT_BOARD_PER_CLIENT=0` (nieuwe kolommen en labels weer gedeeld; lezen blijft per klant gefilterd).
- "Schrijf met AI" in het postvenster: `POST /api/mkt/clients/:id/ai/post-captions` (alleen team). Zelfde AI als bij advertenties (`callClaude`), met het klantprofiel en best-effort de 5 best scorende eigen Instagram-posts als context; geeft 3 varianten met zoekwoorden en hashtags. Em-dashes en dubbele streepjes worden er altijd uitgehaald (`aiCleanText`).
- Een bestand verwijderen dat in een nog te plaatsen post zit (los beeld, carrousel of Reel-omslag) geeft eerst een waarschuwing met de posts (`409` met `in_use`); pas met bevestiging (`?force=1`) wordt het verwijderd.
- Voorbeeldbeelden laden een verkleinde versie (`thumbUrl`), openen en publiceren gebruiken het origineel. Bord vegen met de muis op een lege plek; bestanden naar Content slepen uploadt ze.
- "+ Kaart toevoegen" onderaan een kolom maakt een kaart zonder datum ("nog te plannen", op het bord in elke maand zichtbaar, niet in de kalender). Tot november 2026 kreeg zo'n kaart de 1e van de bekeken maand om 12:00, waardoor alle snelle kaarten op de 1e in de kalender stonden (bij Wendy 18 posts op 1 november).
- Het bord opent op "Alle maanden" (`_BOARD_MONTH=null`); "Plan per maand" kiest een maand. Tot november 2026 opende het op de huidige maand, waardoor een idee met een datum in een andere maand verdwenen leek.
- Een kolom met een eigen kleur krijgt die kleur als lichte tint over de hele kolom (`colTint`). Klantlogo's staan zonder witte rand (vullend). De controle vooraf toont "Ingepland" (was "Klaar").
- Geplaatste posts blijven op het bord (de tab "Gepubliceerd" in Contentplanning is weg, november 2026). Een post met status `published` staat in de kolom die Geplaatst, Gepubliceerd of Gepost heet; heeft het bord die niet, dan verschijnt een vaste kolom "Gepost" achteraan (zonder snelle kaart). Heeft het bord weekkolommen (label met "Week 48" enz.), dan staat een geplaatste post in de kolom van zijn ISO-week (datum `scheduled_at`, anders het plaatsingsmoment; niet voor posts ouder dan een half jaar), zodat hij blijft staan waar hij hoorde. De oude kolom zelf wordt bij het plaatsen niet bewaard (status wordt `published`). De kaart krijgt het label "Automatisch gepost" (planner, `published_at`) of "Gepost", met de kanalen uit `ig_published_at` / `fb_published_at` en de tijd. "Ingepland" toont alleen nog het kanaal dat nog moet.
- Kolommen verslepen: de kop van een kolom is sleepbaar (eigen kolommen, team); de pijltjes blijven werken.
- Trello-import (profielmenu, "Trello-bord importeren", alleen eigenaar/manager): de workspace leest de JSON-export van Trello en stuurt de kaarten in porties van max ~60 KB naar `POST /api/mkt/import/trello` (de server neemt standaard maar ~100 KB per aanvraag aan). Lijsten worden kolommen en labels worden labels (zoeken op naam in de gedeelde plus die van de gekozen klant, anders aanmaken, met migratie 037 alleen voor die klant), kaarten worden posts (titel, beschrijving, datum, checklist, http(s)-bijlagen als links). Elke portie in een transactie. "Overslaan als de titel al bestaat" kijkt alleen naar posts van vóór de import (starttijd volgens de server-klok).
- "Jouw posts voor deze week" op het overzicht volgt de vastgezette klant (`overview_client_id`), net als de cijfers en de prio's.

## Werkplekken zijn gescheiden
- Elke werkplek is op zichzelf en hoort bij één gebruiker of bureau. Werkplekken worden nooit aan elkaar gekoppeld, en data mag nooit van de ene naar de andere werkplek lopen.
- In de code hangt alles aan `workspace_id`, en elke aanvraag controleert dat de klant bij de werkplek van de sessie hoort (`clientInWorkspace`). Meta-gegevens komen alleen uit de eigen klant- of werkplekkoppeling.
- Let op met de hand ingevulde ID's: een advertentieaccount- of Instagram-ID van een andere organisatie in een klant zetten werkt als een achterdeur, als het token bij Meta toegang heeft. Dat is niet toegestaan.
- Fleur (platform-admin, gebruiker 31) mag alleen bij de werkplekken van Dynamic en van haar eigen bureau. Dat wordt ingesteld via `mkt_workspace_ids`.

## Agenda (To do & planning)
- Eén takenlijst (`marketing.client_items`, kind `todo`), drie weergaven: menu "Agenda" (alle klanten), de To do-tab per klant (vast op die klant) en "Jouw prio's voor vandaag" op het overzicht. Afvinken op de ene plek is overal afgevinkt.
- Migratie 030: `planned_date` (gepland op) naast `due_date` (deadline), tijd, duur, prioriteit (laag/normaal/hoog), type (taak/afspraak), interne taken (`client_id` leeg).
- Herhaling: een reeks is een rij met kind `todo_series`. De keren worden berekend, niet opgeslagen. Een aangepaste of afgevinkte keer wordt een eigen rij met `series_id` + `occ_date`; een overgeslagen keer kind `todo_skip`.
- Team, en sinds december 2026 ook een klant-login met de volledige weergave: die ziet in de To do-tab de agenda, altijd vast op de eigen klant (`agFilter`, `agOwnRow`, `agFields`): nooit interne taken of taken van een andere klant, de klantenlijst bevat alleen de eigen klant, een nieuwe taak hoort altijd bij de eigen klant. Categorieën alleen lezen. Met `MKT_CLIENT_FULL=0` krijgen klant-logins weer 403 op `/api/mkt/agenda*` en de oude lijst.
- Prio's op het overzicht: is er bij Gegevens een klant vastgezet (`overview_client_id`), dan alleen die klant, anders alle klanten. Een teamlid ziet de eigen taken en taken zonder eigenaar; de platform-admin alles.
- Achterstallig: niet afgevinkte taken van eerdere dagen, plus gemiste herhalingen van de laatste 7 dagen.
- Zonder migratie 030: het overzicht en de klanttab werken zoals voorheen; het menu Agenda meldt dat de migratie nodig is.
- Categorieën met een eigen kleur (migratie 031, `marketing.agenda_categories`, `client_items.category_id`): per werkplek bij Instellingen, beheer door eigenaar of manager. In de agenda de schakelaar "Kleur op klant" of "Kleur op categorie" (per browser onthouden). Een categorie verwijderen laat de taken staan. Zonder migratie 031 werkt de agenda zonder categorieën.
- Toewijzen (agenda, To do, Personen bij een post): teamleden en klant-logins van dezelfde werkplek, nooit accounts van een andere werkplek. Klant-logins zelf kunnen alleen het team kiezen; wie er al op stond blijft staan (agenda: `keepAssignee`, posts: `clientAssignees`; het takenvenster zet zo iemand er als keuze bij, anders wiste opslaan de toewijzing). Terugval: `MKT_ASSIGN_CLIENTS=0`. De lijsten worden bij elke wissel van werkplek leeggemaakt (`bootstrap`), anders bleven namen van de vorige werkplek staan.
- Later: een abonnementslink (iCal) zodat Google- en Apple-agenda de taken kunnen tonen (eenrichting).

## Ad Machine: Campagne-assistent
- Eerste kaart in de Ad Machine (`caOpen(tab)` / `caRun`), alleen het team. Twee tabbladen: Campagnes en Organisch. Periode per keer te kiezen: 7, 14, 21 of 28 dagen (`assistDays`, standaard 28), altijd vergeleken met de even lange periode ervoor. Tot december 2026 was het vast 7 dagen met een drempel van 40 euro, waardoor bij Serac (283 euro, 360 klikken, 0 leads, alle advertenties op pauze) "Niets bijzonders" verscheen.
- Campagnes (`POST /api/mkt/clients/:id/campaign-assistant`, body `{ dagen }`): gekoppelde campagnes van de klant, campagne- en advertentieniveau, statussen, vervaldatum van de koppeling. Controles in `campaignSignals` met `CAMP_NORMS` (kosten per lead 20, CPM 15, unieke CTR 2%, LP naar lead 3%, frequentie 3,5 over de periode zoals het tabblad Campagnes):
  - hoog: koppeling verlopen, geld zonder leads vanaf 1x de norm per lead (ook als de campagne nu uit staat), campagne aan maar alle advertenties op pauze, advertentie afgekeurd of met probleem;
  - aandacht: wel klikken (50+) of paginabezoeken (30+) maar 0 leads ("controleer de meting"), kosten per lead boven de norm of 30% gestegen, frequentie, weinig klikken, pagina zet weinig om, duur adverteren, levert niet (niet bij een campagne die korter dan 3 dagen loopt), advertentie zonder leads terwijl andere wel leveren;
  - goed: campagne loopt goed, beste advertentie; info: te weinig gegevens (minder dan de norm per lead uitgegeven), en bij 0 leads de advertentie met de meeste en de minste klikken.
  - "Niets bijzonders" alleen als er genoeg gegevens waren; anders "Te weinig gegevens". Plus een overzichtstabel per campagne en advertentie (ook gepauzeerde): besteed, vertoningen, klikken, CTR, per klik, leads, per lead.
- Organisch (`POST /api/mkt/clients/:id/organic-assistant`, body `{ dagen }`, controles in `organicSignals`): de planning uit de eigen database (ingeplande automatische posts die niet gaan lukken volgens `postReadiness`, mislukte automatische posts, niets ingepland voor de komende 7 dagen, wacht op goedkeuring binnen 3 dagen, wijzigingen gevraagd; per punt max 5 posts) en de Instagram-resultaten van de gekozen periode. Die cijfers komen uit precies dezelfde code als de rapportage: `metaInsightsHandler` wordt intern aangeroepen via `runInternal`. Normen uit de KPI's organisch van de werkplek (`loadOrganicKpis`).
- `postReadiness(wsId, client)` is de controle vooraf als functie; de route `posts/readiness` en de assistent gebruiken hem allebei (bij de omzetting getest: zelfde antwoord als ervoor).
- De AI (`assistExplain`) schrijft alleen de samenvatting en de uitleg en het advies bij de gevonden punten (JSON per id; onbekende id's genegeerd; em-dashes eruit), met de juiste periode. Lukt de AI niet, dan blijven de standaardteksten. Uit: `MKT_CAMP_ASSIST_AI=0`.
- Per punt "Zet in To do": een taak voor vandaag in de agenda van die klant (prioriteit hoog bij Direct doen).
- Derde tabblad Leads, "Van advertentie tot lid" (`POST /api/mkt/clients/:id/lead-funnel`, body `{ dagen }`): de uitgaven en Meta-leads van de gekoppelde campagnes naast de leads van de gekoppelde praktijk in het CRM (alleen lezen, `public.leads` en `belpogingen`). Trechter met de definities van het dashboard (`leadFunnelCount`: lid = funnel_stage won of Lid Geworden, geen interesse = lost of Geen interesse, afspraak = afspraakdatum of Afspraak Gepland/Geweest, benaderd = contact, belpoging of andere status dan nieuw), leads die in de periode binnenkwamen (Amsterdamse dagen), tegen de periode ervoor. Controles in `leadFunnelSignals`, alleen feiten en vergelijkingen: leads niet opgepakt (ouder dan 24 uur, max 60 dagen, geen contact, belpoging of afspraak), geld zonder leads in het CRM, Meta telt de leads niet (of andersom), aandeel leden 30% lager dan ervoor, meer dan de helft geen interesse, reactietijd (middelste waarde) boven 24 uur, kosten per lid, UTM-advies. Per campagne alleen voor leads met een `utm_campaign` gelijk aan het campagne-ID of de naam. Nooit namen, e-mail of telefoon in de workspace of naar de AI, alleen aantallen en datums. Uit: `MKT_LEADFUNNEL=0`.
- Koppeling klant en praktijk (migratie 038, `marketing.clients.praktijk_code`, uniek): alleen de superadmin vult hem in bij Gegevens ("Koppeling met het CRM"); de code moet in `public.praktijken` bestaan en mag niet al aan een andere klant hangen (in welke werkplek dan ook), zodat geen andere werkplek bij de leads van Dynamic kan. Zonder migratie: tabblad meldt "niet gekoppeld".
- Niets van de assistent gebeurt automatisch: alles op knopdruk. Een automatische versie (dagelijks, met To do's) eerst testen bij één klant, op verzoek van de eigenaar.

## Geen naam van de AI in beeld
- In de workspace nooit "Claude" of "Anthropic" tonen (verzoek eigenaar, december 2026). Neutrale tekst: "Er wordt een analyse gemaakt...", "Bezig...", "Analyse", hooguit het label "AI". Foutmeldingen van de AI-dienst gaan eerst door `aiNeutral` (haalt model- en leveranciersnamen weg); "AI-sleutel ontbreekt in Render" in plaats van de naam van de sleutel. In de code (comments, functienamen) mag de naam blijven.

## Beveiligingsheaders
- Tekst in de pagina's altijd via `esc()` (zet ook aanhalingstekens om, dus veilig binnen attributen). Tekst in een JavaScript-string binnen een attribuut (`onclick="f('...')"`) via `escJs()`. Nooit ruwe tekst van gebruikers in HTML plakken.
- De workspace-login heeft een rem: 10 mislukte pogingen per 15 minuten per IP-adres (geslaagde logins tellen niet). Uitzetten: `MKT_LOGIN_LIMIT=0`.
- `/api/churn-forecast` geeft geen voorbeeldcijfers meer terug (die kwamen in de Excel-export); er is nog geen echte voorspelling. Demo-cijfers: `CHURN_FORECAST_DEMO=1`.
- `helmet` in `src/server.js` zet HSTS, X-Frame-Options, nosniff en Referrer-Policy. De volledige CSP van helmet staat bewust uit, omdat de pagina's veel inline scripts gebruiken.
- Daarnaast: Permissions-Policy (camera, microfoon, locatie, betalingen en USB uit) en een basis-CSP (`base-uri 'self'; object-src 'none'; frame-ancestors 'self'; upgrade-insecure-requests`). Terugdraaien: env `SECURITY_HEADERS_EXTRA=0`.
- Volgende stap (apart en per pagina getest): een strengere CSP met `script-src`, eerst als Report-Only.

## Toegang tot create-user
- Alleen de superadmin (`admin@dynamic-health-consultancy.nl`) mag in create-user. Andere admins alleen als de superadmin dat aanvinkt in het gebruikersvenster ("Toegang tot create-user", `public.users.create_user_access`, migratie 029). Standaard uit.
- Dit geldt voor de pagina en voor alle routes die create-user gebruikt: `/api/admin/users*`, `/api/admin/create-user*`, `/api/admin/login-report` en `/api/mkt/admin/*`. Het churn-dashboard en het portaal (`/api/admin/praktijk-overzicht`, `/api/admin/praktijken`) blijven voor alle admins.
- Zonder migratie 029: alleen de superadmin. Terugval naar de oude situatie (elke admin): env `CREATE_USER_ALL_ADMINS=1`.

## Klant-logins (rol client)
- Een klant-login is opgesloten in de eigen klant (`mktClientLocked`, `mktClientAllowed`). Sinds december 2026 ziet hij de volledige workspace van die klant (`client_full` in `/api/mkt/auth/me`, `clientFull()` in de workspace): Overzicht, Gegevens, Content planning, To do, Campagnes, Campagnebeheer en Rapportage. Koppelingen en Ad Machine blijven verborgen.
- Stap 1 (alleen bekijken): Gegevens, Campagnes en Campagnebeheer zonder knoppen om iets te wijzigen (`roStrip` haalt de beheerknoppen weg, de server weigert ze ook). Bij de campagnedata geen richtlijnen of labels als "aandachtspunt" (verzoek Fleur).
- Campagnedetail (`meta-campaigns/:id/detail`) voor een klant-login alleen bij een campagne die aan de eigen klant gekoppeld is of voor hem gemaakt (`clientOwnsCampaign`), omdat het token van de werkplek kan zijn. De advertentie-inhoud (`meta-ads/:id/creative`) blijft alleen voor het team.
- AI-analyses (KPI, organisch, doelgroep) mogen voor een klant-login, max 5 per dag per klant (`clientAiGuard`, in het geheugen van de server; mislukte analyses tellen niet mee). Bij de organische analyse ziet de klant de normtabel niet.
- Isolatie: een klant-login ziet alleen data van de eigen klant. Elke route met een klant moet `mktClientAllowed` / `mktClientMayView` gebruiken of klanten weigeren; een route met een los ID (post, bestand, taak, reactie) filtert in de query ook op `client_id`. Gecontroleerd in december 2026, daarbij dichtgezet:
  - `PUT meta-ids` alleen voor het team (een klant kon het Instagram- of advertentie-ID van een andere klant invullen; met het werkplek-token zag hij dan die cijfers en zou de planner daarheen plaatsen).
  - `media/:id/insights` voor een klant alleen bij een post van het eigen Instagram-account (`mediaOfAccount`, vergelijkt de gebruikersnaam).
  - `my-tasks` voor een klant alleen taken van de eigen klant; `overview/pinned-client` geeft een klant geen klant-ID.
- De notities bij Gegevens mag de klant zien (besluit eigenaar).
- Uitzetten: `MKT_CLIENT_FULL=0`, dan weer de oude, beperkte weergave (Content planning, To do, Campagnes).
- Stap 2 (organische content aanpassen, `mktMayEditContent` / `canEditContent()`): posts van de eigen klant maken, bewerken, verslepen en verwijderen, de volgorde opslaan en bestanden van de eigen klant verwijderen. Blijft bij het team: automatisch publiceren en het publiceerkanaal (de server negeert die velden van een klant), "ter goedkeuring" zetten, Nu publiceren, de controle vooraf, "Schrijf met AI", kolommen beheren en labels aanmaken of verwijderen. De tijd van een post die automatisch geplaatst gaat worden verzet een klant niet (403; vergelijking op hele minuten; in het venster staat de datum vast met uitleg). Elke bewerking filtert in de query op `client_id` van de klant.
- Stap 3 (To do = de agenda vast op de eigen klant): zie Agenda.
- De Ad Machine pakken we later aan (alleen de concurrentie-analyse is vernieuwd, zie hieronder).

## Ad Machine: concurrentie-analyse
- Drie stappen in de workspace (`admOpenConcurrentie`): 1. wie (concurrent, of vak plus plaats), 2. knop naar de gratis openbare Meta Ad Library (`admOpenAdLibrary`, opent facebook.com/ads/library met de zoekterm en land NL, zonder API of account), 3. plakken wat je zag (mag leeg). Daarna "Maak de analyse".
- Claude zoekt daarbij zelf op internet (server-tool `web_search_20260318`, max 5 zoekopdrachten, `callClaudeWeb`): websites, aanbod, prijzen en reviews. De advertenties zelf komen alleen uit wat geplakt is; Claude verzint nooit advertenties. Bronnen staan onder de analyse (alleen http(s)-links). `pause_turn` wordt hervat (max 5 keer, met de container), alleen de tekst na de laatste zoekactie gaat terug.
- Geen land in `user_location` (kan een fout geven als de zoekdienst het land niet kent); "Nederland" staat in de opdracht.
- De oude automatische zoekfunctie via de Ad Library API (`/ad-library`, vraagt identiteitsverificatie bij Meta) staat niet meer in het scherm. Geen externe diensten die de Ad Library scrapen (mag niet volgens de Meta-voorwaarden).
- Uitzetten: `MKT_ADM_WEBSEARCH=0` (dan alleen een analyse van wat geplakt is, zoals voorheen).

## Platform-admins
- Een dashboard-admin die in de workspace inlogt met het admin-wachtwoord is platform-admin. De login wordt vastgelegd op `public.users` en niet op het marketing-account.
- Welke workspaces een platform-admin ziet: `public.users.mkt_workspace_ids` (migratie 028). NULL = alle workspaces. Dit geldt in de workspace-kiezer en in create-user (tab Marketing), niet in het churn-dashboard.
- Het label "Bron" (Facebook of Instagram-login) in de rapportage is alleen zichtbaar voor de superadmin in de workspace (`IS_SUPER`, vlag `superadmin` uit `/api/mkt/auth/me`). Andere gebruikers zien het niet.
- Instellen via create-user, tab Marketing, knop "Werkplekken" bij het account. Alleen de superadmin (`admin@dynamic-health-consultancy.nl`) ziet die knop en mag dit wijzigen. De superadmin ziet zelf altijd alles.
- Fleur heeft één e-mailadres met twee accounts: dashboard-admin (gebruiker 31) en owner van haar marketing-werkplek (account 2). Het wachtwoord bepaalt de route. Zijn beide wachtwoorden gelijk, dan wint het marketing-account en komt ze niet meer bij Dynamic.

## Leadformulieren (portaal)
- Alle formulieren posten naar `/leads` (server.js). De server trekt het telefoonnummer eerst gelijk (`normalizePhoneNL`): alleen cijfers, en +31 / 0031 / 31 wordt een 0. Daarna de controle `^[0-9]{10,}$`. Terugdraaien: env `LEADS_PHONE_NORMALIZE=0`.
- Elk formulier moet zelf ook alleen de cijfers versturen en bij minder dan 10 cijfers een melding bij het veld geven, nooit alleen "Er ging iets mis". Tot november 2026 weigerden Serac, Fysio Faster, Krommenie en Vitaal Fysiotherapie (Katwijk) daardoor nummers als "06-12345678".
- Belpogingen (dashboard, "Belpoging beheren"): uitkomsten Geen gehoor, Ingesproken, Gesproken (`gesproken`, december 2026) en Verkeerd moment; `belpogingen.uitkomst` is vrije tekst, zonder databaseregel. Knop "Bedenktijd": registreert de poging als Gesproken (met notitie en eventueel de volgende belpoging) en zet de lead op status `Bedenktijd` (POST `/api/belpoging` met `bedenktijd: true`). Dit stuurt bewust geen 48-uursmail; die hoort alleen bij de mailflow na een afspraak. Een lead in Bedenktijd blijft Bedenktijd bij een volgende poging (tot afspraak, lid of geen interesse); een openstaande 48-uursherinnering uit de mailflow wordt dan afgevinkt (`followup_sent`), want vroeger ging de status naar Benaderd en ging die mail ook niet meer uit. Oude werking (altijd terug naar Benaderd): `BELPOGING_KEEP_BEDENKTIJD=0`.
- Een lead verwijderen in het dashboard verwijdert ook de `lead_events`. Sinds migratie 035 blijft er een spoor in `public.leads_verwijderd` (lead-ID, praktijk, datum binnen, event-ID, fbclid, campagne, wie en wanneer), bewust zonder naam, e-mail of telefoon.
- Koppeling met Meta per lead (migratie 035): `leads.meta_event_id`, `fbclid`, `utm_source/medium/campaign` en `landing_url` (alleen het paginadres). Wordt apart en best-effort opgeslagen na het aanmaken van de lead; ontbreken de kolommen, dan komt de lead gewoon binnen.
- Conversions API: `fbc` en `fbp` komen uit de cookies `_fbc` / `_fbp` (`readCookie`; er is geen cookie-parser, `req.cookies` bestaat niet). Zonder `_fbc` maar met `fbclid` in de link wordt `fb.1.<tijd>.<fbclid>` opgebouwd. Het telefoonnummer wordt voor Meta met landcode gehasht (`capiPhone`: 06... wordt 316...); in de database blijft het 06... Uitzetten: `LEADS_TRACKING=0`.
