export const journal: Record<string, string> = {
  // JournalView
  'Every write, refusal and drift, newest first': 'Chaque écriture, refus et modification hors gate, du plus récent au plus ancien',
  events: 'événements',
  '{n} event': '{n} événement',
  '{n} events': '{n} événements',
  'refused or failed': 'refusés ou en échec',
  'read hidden': 'lecture masquée',
  'reads hidden': 'lectures masquées',
  Zone: 'Zone',
  'All zones': 'Toutes les zones',
  Actor: 'Auteur',
  'Actor: role, repo, email, key…': 'Auteur : rôle, dépôt, e-mail, clé…',
  'Actor category': "Type d'auteur",
  Everyone: 'Tous',
  Pipelines: 'Pipelines',
  Humans: 'Humains',
  'API keys': 'Clés API',
  Decision: 'Décision',
  All: 'Toutes',
  Period: 'Période',
  'Last 24 hours': 'Dernières 24 heures',
  'Last 7 days': '7 derniers jours',
  'Last 30 days': '30 derniers jours',
  'All time': 'Depuis le début',
  'Also show lookups and dry runs: lists, reads, plans and adoption previews':
    "Afficher aussi les consultations et les essais à blanc : listes, lectures, vérifications et aperçus d'adoption",
  'Include reads': 'Inclure les lectures',
  Clear: 'Effacer',
  'The journal could not be loaded': "Le journal n'a pas pu être chargé",
  'Nothing recorded': 'Aucun événement enregistré',
  'Only reads match these filters: turn on Include reads to see them.':
    'Seules des lectures correspondent à ces filtres : activez Inclure les lectures pour les voir.',
  'No event matches these filters.': 'Aucun événement ne correspond à ces filtres.',
  Today: "Aujourd'hui",
  Yesterday: 'Hier',
  'Loading…': 'Chargement…',
  'Load older events': 'Charger les événements plus anciens',

  // AuditItem, ActorChip, CopyText, Footer
  on: 'sur',
  'as {teams}': 'en tant que {teams}',
  Details: 'Détails',
  Identity: 'Identité',
  subject: 'sujet',
  Request: 'Requête',
  'request id': 'id de requête',
  'Snapshot before': 'Sauvegarde avant',
  'provider snapshot id': 'id de sauvegarde du fournisseur',
  Action: 'Action',
  Gate: 'Gate',
  'Copy {label}': 'Copier : {label}',
  Copied: 'Copié',
  'Gate version': 'Version du gate',
  'Made with': 'Fait avec',
  love: 'amour',
  by: 'par',

  // format.ts, duration.ts
  'just now': "à l'instant",
  'in a moment': 'dans un instant',
  '{n} d': '{n} j',

  // labels.ts: status
  Managed: 'Géré',
  Drifted: 'Modifié hors gate',
  Pending: 'En attente',
  'Not managed': 'Hors gate',
  Missing: 'Manquant',
  'Managed by the gate: created or adopted through it, and changed only by the team that owns it.':
    "Géré par le gate : créé ou adopté par lui, et modifié seulement par l'équipe propriétaire.",
  'Managed by the gate, but changed outside it. Writes on it are blocked until it is adopted again.':
    "Géré par le gate, mais modifié hors gate. Les écritures sont bloquées jusqu'à ce qu'il soit adopté de nouveau.",
  'Written by the gate, waiting for the next read of the zone to confirm it.':
    'Écrit par le gate, en attente de la prochaine lecture de la zone pour le confirmer.',
  'Not managed by the gate (read-only): it exists at the DNS provider and the gate leaves it untouched until someone adopts it.':
    "Hors gate (lecture seule) : il existe chez le fournisseur DNS et le gate n'y touche pas tant que personne ne l'adopte.",
  'Managed by the gate, but deleted outside it.': 'Géré par le gate, mais supprimé hors gate.',

  // labels.ts: categories, decisions, operations
  Human: 'Humain',
  Pipeline: 'Pipeline',
  'API key': 'Clé API',
  Applied: 'Appliqué',
  Refused: 'Refusé',
  Failed: 'En échec',
  Created: 'Créé',
  Changed: 'Modifié',
  Deleted: 'Supprimé',
  Adopted: 'Adopté',
  'Drift detected': 'Modification hors gate détectée',
  Expired: 'Expiré',
  Transferred: 'Transféré',

  // labels.ts: refusal reasons
  'Not allowed by policy (role scope or protected record)': 'Interdit par la politique (périmètre du rôle ou enregistrement protégé)',
  'Record is not managed by the gate': "L'enregistrement est hors gate",
  'Record is owned by another team': "L'enregistrement appartient à une autre équipe",
  'Not a member of the selected team': "Pas membre de l'équipe choisie",
  'Plan made for another team': 'Vérification faite pour une autre équipe',
  'Record changed outside the gate': "L'enregistrement a été modifié hors gate",
  'Zone changed since it was read (If-Match)': 'La zone a changé depuis sa lecture (If-Match)',
  'Too many changes in one request': 'Trop de modifications dans une seule requête',
  'Rejected by the DNS provider validation': 'Rejeté par la validation du fournisseur DNS',
  'Zone busy, lock not acquired in time': 'Zone occupée, verrou non obtenu à temps',
  'The DNS provider returned an error': 'Le fournisseur DNS a renvoyé une erreur',
  'Zone not managed by the gate': 'Zone hors gate',
  'Operation not allowed through the gate': 'Opération interdite via le gate',
  'HTTPS required, but the forwards of the zone answer HTTP only': "HTTPS exigé, mais les redirections de la zone ne répondent qu'en HTTP",
  'Invalid URL forward': "Redirection d'URL invalide",
  'Not signed in': 'Non connecté',

  // labels.ts: actions
  '{label} (assistant)': '{label} (assistant)',
  'Zone save': 'Enregistrement de la zone',
  'Add records': "Ajout d'enregistrements",
  'Delete record': "Suppression d'un enregistrement",
  'Zone check': 'Contrôle de la zone',
  'Zone read': 'Lecture de la zone',
  'Apply changes': 'Application des modifications',
  'Set a URL forward': "Définition d'une redirection d'URL",
  'Delete a URL forward': "Suppression d'une redirection d'URL",
  Adoption: 'Adoption',
  'Drift check': 'Contrôle des modifications hors gate',
  Expiry: 'Expiration',
  Reconcile: 'Réconciliation',
  'List zones': 'Liste des zones',
  'List record sets': 'Liste des enregistrements',
  'Read a record set': "Lecture d'un enregistrement",
  'Search the journal': 'Recherche dans le journal',
  'Explain a decision': "Explication d'une décision",
  'Who can': 'Qui peut',
  'Plan a change': "Vérification d'une modification",
  'Apply a plan': "Application d'une vérification",
  'Preview an adoption': "Aperçu d'une adoption",
  'List teams': 'Liste des équipes',
  'Read a team': "Lecture d'une équipe",
  'List transfers': 'Liste des transferts',
  'Transfer request': 'Demande de transfert',
  'Transfer approval': 'Approbation de transfert',
  'Transfer rejection': 'Refus de transfert',
  'Ownership transfer': 'Transfert de propriété',
  'Transfer expiry': 'Expiration de transfert',
  'Assistant sign-in': "Connexion d'un assistant",

  // labels.ts: adoption refusals
  'Protected by the base policy': 'Protégé par la politique de base',
  'Managed by the DNS provider (SOA, name servers or locked record)':
    'Géré par le fournisseur DNS (SOA, serveurs de noms ou enregistrement verrouillé)',
  'Uses a routing policy of the DNS provider': 'Utilise une politique de routage du fournisseur DNS',
  'Already owned by another team': 'Appartient déjà à une autre équipe',
  'Already managed by the gate': 'Déjà géré par le gate',
  'Outside your adoption scope': "Hors de votre périmètre d'adoption",
  'Target is relative to the zone (no trailing dot): fix it at the DNS provider first':
    "Cible relative à la zone (sans point final) : corrigez-la d'abord chez le fournisseur DNS",
  'A forward the gate cannot read: fix it at the DNS provider first':
    "Une redirection que le gate ne sait pas lire : corrigez-la d'abord chez le fournisseur DNS",
  'Several forwards at this name: keep only one at the DNS provider first':
    "Plusieurs redirections sur ce nom : n'en gardez d'abord qu'une chez le fournisseur DNS",
  'Forward entry of the DNS provider: adopt the URL forward itself':
    "Entrée de redirection du fournisseur DNS : adoptez la redirection d'URL elle-même",
  'Refused by the DNS provider validation of forwards': 'Refusé par la validation des redirections du fournisseur DNS',

  // labels.ts: write refusals
  'Someone changed these records since you loaded the zone. Reload the zone, check your changes and review them again.':
    "Quelqu'un a modifié ces enregistrements depuis le chargement de la zone. Rechargez la zone, contrôlez vos modifications et vérifiez-les de nouveau.",
  'A record set you change no longer exists, or the zone is not managed by the gate.':
    "Un enregistrement que vous modifiez n'existe plus, ou la zone est hors gate.",
  'Your roles do not allow this change, or a record set is protected by the base policy.':
    'Vos rôles ne permettent pas cette modification, ou un enregistrement est protégé par la politique de base.',
  'A record set you change belongs to another team, or was deleted recently and is reserved for another team: only that team can change or create it. Ask for a transfer if it should move.':
    "Un enregistrement que vous modifiez appartient à une autre équipe, ou a été supprimé récemment et reste réservé à une autre équipe : seule cette équipe peut le modifier ou le créer. Demandez un transfert s'il doit changer d'équipe.",
  'A record set with this name and type already exists and is not managed by the gate. Ask an administrator to adopt it, then edit it.':
    "Un enregistrement de ce nom et de ce type existe déjà, hors gate. Demandez à un administrateur de l'adopter, puis modifiez-le.",
  'A record set was changed outside the gate. An administrator must adopt it again before it can be changed.':
    "Un enregistrement a été modifié hors gate. Un administrateur doit l'adopter de nouveau avant toute modification.",
  'Another change is being written to this zone. Try again in a minute.':
    "Une autre modification est en cours d'écriture dans cette zone. Réessayez dans une minute.",
  'The DNS provider returned an error. Nothing was changed: try again later.':
    "Le fournisseur DNS a renvoyé une erreur. Rien n'a été modifié : réessayez plus tard.",
  'The gate rejected the request as invalid.': 'Le gate a rejeté la requête comme invalide.',
  'The DNS provider rejected the change as invalid.': 'Le fournisseur DNS a rejeté la modification comme invalide.',
  'Too many changes at once for your role. Apply them in smaller batches.':
    'Trop de modifications à la fois pour votre rôle. Appliquez-les par plus petits lots.',
  'This review expired before it was applied. Review the changes again.':
    "Cette vérification a expiré avant d'être appliquée. Vérifiez de nouveau les modifications.",
  'This review is no longer valid. Review the changes again.':
    "Cette vérification n'est plus valide. Vérifiez de nouveau les modifications.",
  'This zone is not managed by the gate.': 'Cette zone est hors gate.',
  'Confirm your identity: you are sent to sign in again, your changes are kept.':
    'Confirmez votre identité : vous allez vous reconnecter, vos modifications sont conservées.',
  'A record set is read-only for the gate (managed by the provider, routing policy or locked).':
    'Un enregistrement est en lecture seule pour le gate (géré par le fournisseur, politique de routage ou verrouillé).',
  'You are not a member of the team the changes are made for: reload the page to see your teams.':
    "Vous n'êtes pas membre de l'équipe pour laquelle les modifications sont faites : rechargez la page pour voir vos équipes.",
  'This review was made for another team. Review the changes again.':
    'Cette vérification a été faite pour une autre équipe. Vérifiez de nouveau les modifications.',
  'A forward requires HTTPS, but the forwards of this zone answer plain HTTP only (no HTTPS redirect subscription on the domain). Untick "Require HTTPS" or order the subscription at the DNS provider.':
    "Une redirection exige HTTPS, mais les redirections de cette zone ne répondent qu'en HTTP (pas d'abonnement de redirection HTTPS sur le domaine). Décochez « Exiger HTTPS » ou souscrivez l'abonnement chez le fournisseur DNS.",
  'A URL forward is invalid: the URL must be an absolute http:// or https:// address, and title, keywords and description only apply to a frame.':
    "Une redirection d'URL est invalide : l'URL doit être une adresse absolue en http:// ou https://, et le titre, les mots clés et la description ne s'appliquent qu'à un cadre.",
  'The gate refused the change.': 'Le gate a refusé la modification.',

  // permissions.ts
  '{list} and {last}': '{list} et {last}',
  'every zone': 'toutes les zones',
  'zones matching {globs}': 'les zones correspondant à {globs}',
  'the zones in folder {folders}': 'les zones du dossier {folders}',
  'the zones in folders {folders}': 'les zones des dossiers {folders}',
  '{types} records': 'enregistrements {types}',
  records: 'enregistrements',
  '{records} matching {hosts}': '{records} correspondant à {hosts}',
  read: 'lire',
  write: 'écrire',
  adopt: 'adopter',
  'Read {where}': 'Lire {where}',
  '{verbs} {records} in {where}': '{verbs} les {records} dans {where}',
  'Browse {where} in this console': 'Parcourir {where} dans cette console',
  'Write URL forwards in {where}': "Écrire les redirections d'URL dans {where}",
  'Write URL forwards matching {hosts} in {where}': "Écrire les redirections d'URL correspondant à {hosts} dans {where}",
  'Manage DNSSEC and zone settings of {where}': 'Gérer DNSSEC et les réglages de zone pour {where}',
  'Manage the zone profiles of the EuroDNS accounts': 'Gérer les profils de zone des comptes EuroDNS',
  'Manage zone profiles: no effect, granted on {where} or on some records instead of every zone':
    'Gérer les profils de zone : sans effet, accordé sur {where} ou sur certains enregistrements au lieu de toutes les zones',
  'Read domain details of {where}': 'Lire les informations de domaine pour {where}',
  'Manage the API keys of your teams for {where}': 'Gérer les clés API de vos équipes pour {where}',
  'View the policy and simulate decisions': 'Consulter la politique et simuler des décisions',
  'Propose policy revisions': 'Proposer des révisions de la politique',
  'Approve policy revisions': 'Approuver des révisions de la politique',

  // http.ts
  'Redirecting to sign-in': 'Redirection vers la connexion',
  'Read zones, records, teams and the journal': 'Lire les zones, les enregistrements, les équipes et le journal',
  'Prepare changes': 'Préparer des modifications',
  'Change records and forwards': 'Modifier les enregistrements et les redirections',
  'Adopt records': 'Adopter des enregistrements',
  'Ownership transfers': 'Transferts de propriété',
  'Read the policy': 'Lire la politique',
};
