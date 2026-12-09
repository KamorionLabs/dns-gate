// Zones page, health summary, adoption panel, URL forwards and the helpers behind them.
export const zones: Record<string, string> = {
  // Zones page
  '“{q}” in folder {folder}': '« {q} » dans le dossier {folder}',
  'folder {folder}': 'le dossier {folder}',
  'managed by the gate': 'sous gestion du gate',
  'not managed (read-only)': 'hors gate (lecture seule)',
  '{n} record set managed across them': '{n} enregistrement géré dans ces zones',
  '{n} record sets managed across them': '{n} enregistrements gérés dans ces zones',
  'How the gate works': 'Fonctionnement du gate',
  'Dismiss the guide': 'Masquer le guide',
  Dismiss: 'Masquer',
  'The gate holds the keys of the DNS providers{list} and changes DNS records for teams, within their permissions. A zone is either':
    'Le gate détient les clés des fournisseurs DNS{list} et modifie les enregistrements DNS pour les équipes, dans la limite de leurs droits. Une zone est soit',
  'The gate holds the keys of the DNS provider{list} and changes DNS records for teams, within their permissions. A zone is either':
    'Le gate détient les clés du fournisseur DNS{list} et modifie les enregistrements DNS pour les équipes, dans la limite de leurs droits. Une zone est soit',
  '(changes go through it) or': '(les modifications passent par lui), soit',
  'not managed': 'hors gate',
  '(shown read-only). In a managed zone, each record set has a status:':
    '(affichée en lecture seule). Dans une zone gérée, chaque enregistrement a un statut :',
  'Next steps': 'Étapes suivantes',
  'Adopt existing records': 'Adopter les enregistrements existants',
  'Export Terraform': 'Exporter en Terraform',
  'Zones could not be loaded': 'Impossible de charger les zones',
  'Search zones': 'Rechercher une zone',
  Folder: 'Dossier',
  'All folders': 'Tous les dossiers',
  'Show zones': 'Zones affichées',
  'Needs attention': 'À traiter',
  'Managed by the gate': 'Gérées par le gate',
  'No managed zone matches {what}.': 'Aucune zone gérée ne correspond à {what}.',
  'Nothing needs attention: no drifted or pending record set.':
    'Rien à traiter : aucun enregistrement modifié hors gate ni en attente.',
  'No zone is managed yet. Bring a zone of the account under management below, or add it to the gate configuration.':
    "Aucune zone n'est encore gérée. Placez une zone du compte sous gestion ci-dessous, ou ajoutez-la à la configuration du gate.",
  'No zone is managed yet. Add zones to the gate configuration to see them here.':
    "Aucune zone n'est encore gérée. Ajoutez des zones à la configuration du gate pour les voir ici.",
  'Open {zone}': 'Ouvrir {zone}',
  'record sets': 'enregistrements',
  synced: 'synchronisée',
  'Folder at the DNS provider': 'Dossier chez le fournisseur DNS',
  'No DNS zone': 'Pas de zone DNS',
  'The domain is in the provider account but has no DNS zone there (registered only, e.g. parked)':
    'Le domaine est dans le compte du fournisseur, mais aucune zone DNS n’y est hébergée (domaine seulement enregistré, par exemple parqué)',
  '{n} drifted': '{n} modifiés hors gate',
  '1 drifted': '1 modifié hors gate',
  '1 managed': '1 géré',
  '{n} pending': '{n} en attente',
  'Last write': 'Dernière écriture',
  'No gate write yet': 'Aucune écriture par le gate',
  'Journal of {zone}': 'Journal de {zone}',
  'Not managed (read-only)': 'Hors gate (lecture seule)',
  'Found at the DNS providers. The gate shows them read-only: no write and no adoption until a zone is managed. Their records are read when you open them.':
    "Trouvées chez les fournisseurs DNS. Le gate les affiche en lecture seule : ni écriture ni adoption tant qu'une zone n'est pas gérée. Leurs enregistrements sont lus à l'ouverture.",
  'Found at the DNS provider. The gate shows them read-only: no write and no adoption until a zone is managed. Their records are read when you open them.':
    "Trouvées chez le fournisseur DNS. Le gate les affiche en lecture seule : ni écriture ni adoption tant qu'une zone n'est pas gérée. Leurs enregistrements sont lus à l'ouverture.",
  'Only a policy administrator can bring a zone under management.':
    'Seul un administrateur des droits peut placer une zone sous gestion.',
  'No zone matches {what}.': 'Aucune zone ne correspond à {what}.',
  '{n} record set': '{n} enregistrement',
  '{n} record sets': '{n} enregistrements',
  'Manage {zone}…': 'Gérer {zone}…',
  'Manage…': 'Gérer…',
  Cancel: 'Annuler',
  Showing: 'Affichées :',
  of: 'sur',
  'Show {n} more': 'Afficher {n} de plus',
  'Show all': 'Tout afficher',

  // Health summary
  '{n} record set drifted in {zone}': '{n} enregistrement modifié hors gate dans {zone}',
  '{n} record sets drifted in {zone}': '{n} enregistrements modifiés hors gate dans {zone}',
  '{n} record sets drifted in {count} zones': '{n} enregistrements modifiés hors gate dans {count} zones',
  Review: 'Examiner',
  '{n} write pending confirmation in {zone}': '{n} écriture en attente de confirmation dans {zone}',
  '{n} writes pending confirmation in {zone}': '{n} écritures en attente de confirmation dans {zone}',
  '{n} writes pending confirmation in {count} zones': '{n} écritures en attente de confirmation dans {count} zones',
  '{n} refused request in the last 24 hours': '{n} requête refusée ces dernières 24 heures',
  '{n} refused requests in the last 24 hours': '{n} requêtes refusées ces dernières 24 heures',
  'Open the journal': 'Ouvrir le journal',
  '{n} failed request in the last 24 hours': '{n} requête en échec ces dernières 24 heures',
  '{n} failed requests in the last 24 hours': '{n} requêtes en échec ces dernières 24 heures',
  'Zone discovery failed: {error}': 'La découverte des zones a échoué : {error}',
  'See the policy': 'Voir les droits',
  '{zone} not synced for over 30 minutes': '{zone} non synchronisée depuis plus de 30 minutes',
  '{n} zones not synced for over 30 minutes': '{n} zones non synchronisées depuis plus de 30 minutes',
  Open: 'Ouvrir',
  '1 thing needs attention': '1 point à traiter',
  '{n} things need attention': '{n} points à traiter',
  'All good': 'Tout va bien',
  'Every managed record set matches the DNS provider.':
    'Chaque enregistrement géré correspond au fournisseur DNS.',
  'Every managed record set matches the DNS provider, and nothing was refused or failed in the last 24 hours.':
    "Chaque enregistrement géré correspond au fournisseur DNS, et rien n'a été refusé ni n'a échoué ces dernières 24 heures.",
  'Oldest zone sync: {when}.': 'Synchronisation de zone la plus ancienne : {when}.',
  Checking: 'Vérification',

  // Bringing a zone under management
  'Preparing proposal…': 'Préparation de la proposition…',
  'Manage this zone': 'Gérer cette zone',
  'Creates a policy proposal adding {zone} to the managed zones. Once another approver approves it and it is activated, the zone behaves like any managed zone and its records can be adopted.':
    'Crée une proposition de politique qui ajoute {zone} aux zones gérées. Une fois approuvée par un autre approbateur et activée, la zone se comporte comme toute zone gérée et ses enregistrements peuvent être adoptés.',
  'Only a policy administrator (policy.propose) can bring this zone under management. Once a revision adding it is approved and activated, it behaves like any managed zone.':
    "Seul un administrateur des droits (policy.propose) peut placer cette zone sous gestion. Une fois qu'une révision qui l'ajoute est approuvée et activée, elle se comporte comme toute zone gérée.",
  document: 'document',
  'The managed policy layer is disabled in this deployment.':
    'La couche de politique gérée est désactivée dans ce déploiement.',
  'The policy changed while the proposal was prepared. Try again.':
    'La politique a changé pendant la préparation de la proposition. Réessayez.',
  'You are not allowed to propose policy revisions.': "Vous n'êtes pas autorisé à proposer des révisions de politique.",

  // Adoption
  Forward: 'Redirection',
  'Adopt record sets': 'Adopter des enregistrements',
  'Adopt into the gate': 'Adopter dans le gate',
  'You cannot adopt record sets in this zone.': "Vous ne pouvez pas adopter d'enregistrements dans cette zone.",
  'Adoption needs the dns.record.adopt action; ask a policy administrator, or check in the policy simulator.':
    "L'adoption demande l'action dns.record.adopt ; demandez-la à un administrateur des droits, ou vérifiez dans le simulateur.",
  '{n} record sets now managed by the gate': '{n} enregistrements désormais gérés par le gate',
  '{n} record set now managed by the gate': '{n} enregistrement désormais géré par le gate',
  'Owner team': 'Équipe propriétaire',
  request: 'requête',
  journal: 'journal',
  'Manage them with Terraform': 'Les gérer avec Terraform',
  'Paste into your stack, the first plan should be empty: the import blocks bind the existing record sets, nothing is created or changed.':
    "Collez dans votre stack, le premier plan doit être vide : les blocs import rattachent les enregistrements existants, rien n'est créé ni modifié.",
  'What to adopt': 'Quoi adopter',
  'Selected ({n})': 'Sélection ({n})',
  'By filter': 'Par filtre',
  Hosts: 'Noms',
  '(globs: * one label, ** several, @ apex)': '(motifs : * un label, ** plusieurs, @ apex)',
  Types: 'Types',
  '(none = any)': '(aucun = tous)',
  'Preview this filter': 'Prévisualiser ce filtre',
  'your team': 'votre équipe',
  'Only this team will be able to change them through the gate.':
    'Seule cette équipe pourra les modifier via le gate.',
  'The zone changed since the preview.': 'La zone a changé depuis la prévisualisation.',
  'Nothing was adopted. Review the record sets again before confirming.':
    "Rien n'a été adopté. Examinez de nouveau les enregistrements avant de confirmer.",
  'Review again': 'Examiner de nouveau',
  'Will be adopted': 'Seront adoptés',
  'Nothing in this selection can be adopted.': 'Rien dans cette sélection ne peut être adopté.',
  'Adopt {host} {type}': 'Adopter {host} {type}',
  'Cannot be adopted': 'Ne peuvent pas être adoptés',
  Why: 'Motif',
  required: 'obligatoire',
  'e.g. Bring the VPN and CRM records under the infra stack':
    'ex. Placer les enregistrements VPN et CRM dans la stack infra',
  'Explain why: it goes to the journal with the adoption.':
    "Indiquez le motif : il est inscrit au journal avec l'adoption.",
  'Adopting…': 'Adoption…',
  'Adopt {n} record set for {team}': 'Adopter {n} enregistrement pour {team}',
  'Adopt {n} record sets for {team}': 'Adopter {n} enregistrements pour {team}',
  'All or nothing: if any of them changed since this preview, nothing is adopted. Their content is not modified.':
    "Tout ou rien : si l'un d'eux a changé depuis cette prévisualisation, rien n'est adopté. Leur contenu n'est pas modifié.",

  // URL forwards
  'Will be deleted': 'À supprimer',
  'Will change to {forward}': 'Deviendra {forward}',
  'Will change': 'Sera modifiée',
  'URL forwards': 'Redirections URL',
  'HTTP redirects answered by the DNS provider for names of this zone, owned by teams like record sets.':
    'Redirections HTTP servies par le fournisseur DNS pour les noms de cette zone, attribuées aux équipes comme les enregistrements.',
  'Add forward': 'Ajouter une redirection',
  Status: 'Statut',
  Name: 'Nom',
  Kind: 'Type',
  Target: 'Cible',
  Owner: 'Propriétaire',
  'Last change': 'Dernière modification',
  Actions: 'Actions',
  'URL forward of {name}, {status}': 'Redirection URL de {name}, {status}',
  'URL forward of {name}, {status}, owned by {team}': 'Redirection URL de {name}, {status}, propriété de {team}',
  'Select the forward of {host}': 'Sélectionner la redirection de {host}',
  Protected: 'Protégé',
  'Protected by the base policy: no role can change it through the gate, even after adoption.':
    "Protégé par la politique de base : aucun rôle ne peut le modifier via le gate, même après adoption.",
  Frame: 'Cadre',
  'No owner': 'Sans propriétaire',
  'Not managed by the gate': 'Hors gate',
  'Undo the staged change of the forward of {host}': 'Annuler la modification préparée de la redirection de {host}',
  Undo: 'Annuler',
  'Edit the forward of {host}': 'Modifier la redirection de {host}',
  Edit: 'Modifier',
  'Delete the forward of {host}': 'Supprimer la redirection de {host}',
  'Delete (staged, applied after review)': 'Supprimer (préparé, appliqué après relecture)',
  'Read-only: {why}': 'Lecture seule : {why}',
  'Details of the forward of {host}': 'Détails de la redirection de {host}',
  'Protected by the base policy: it cannot be adopted.': 'Protégé par la politique de base : adoption impossible.',
  'It cannot be adopted.': 'Adoption impossible.',
  'Adopt the forward of {host}: not possible. {why}': 'Adopter la redirection de {host} : impossible. {why}',
  Adopt: 'Adopter',
  'Adopt this forward: the gate manages it for a team': 'Adopter cette redirection : le gate la gère pour une équipe',
  'Adopt the forward of {host}': 'Adopter la redirection de {host}',
  'Will be added': 'Sera ajoutée',
  'Not applied yet': 'Pas encore appliquée',
  'Remove the new forward of {host}': 'Retirer la nouvelle redirection de {host}',
  'No URL forward matches the search.': 'Aucune redirection URL ne correspond à la recherche.',
  'Show every forward': 'Afficher toutes les redirections',
  'No URL forward in this zone.': 'Aucune redirection URL dans cette zone.',
  'Add one to send visitors of a name to another address.':
    "Ajoutez-en une pour envoyer les visiteurs d'un nom vers une autre adresse.",

  // Forward form
  'Edit URL forward': 'Modifier la redirection URL',
  'Add a URL forward': 'Ajouter une redirection URL',
  'Visitors of this name are sent to the URL. Type': "Les visiteurs de ce nom sont envoyés vers l'URL. Tapez",
  for: 'pour',
  'itself.': 'elle-même.',
  'The gate will refuse it.': 'Le gate la refusera.',
  'Your roles allow forwards only at names matching': "Vos rôles n'autorisent les redirections que sur les noms correspondant à",
  ': the gate will refuse this one.': ' : le gate refusera celui-ci.',
  'Target URL': 'URL cible',
  'Framing page': 'Page cadre',
  '(optional)': '(facultatif)',
  Title: 'Titre',
  'Example shop': 'Boutique exemple',
  Keywords: 'Mots-clés',
  'shop, gifts': 'boutique, cadeaux',
  Description: 'Description',
  'Gifts delivered in 48 hours': 'Cadeaux livrés en 48 heures',
  'Require HTTPS': 'Exiger HTTPS',
  'The gate refuses the change unless the forwards of this zone answer HTTPS too. It is checked when the change is applied, not stored. The target URL may start with https:// either way.':
    "Le gate refuse la modification si les redirections de cette zone ne répondent pas aussi en HTTPS. C'est vérifié à l'application, pas enregistré. L'URL cible peut commencer par https:// dans tous les cas.",
  'The gate will refuse it: forwards of this zone answer plain HTTP only.':
    'Le gate la refusera : les redirections de cette zone ne répondent qu\'en HTTP simple.',
  'Will be written as': 'Sera écrite ainsi',
  'Keep this change': 'Garder cette modification',
  'Add to the changes': 'Ajouter aux modifications',
  'Nothing is written yet: changes are reviewed together, then applied.':
    "Rien n'est encore écrit : les modifications sont relues ensemble, puis appliquées.",

  // Forward modes and checks (lib/forwards.ts)
  'Permanent redirect': 'Redirection permanente',
  'Browsers and search engines remember the new address. For a name that moved for good.':
    'Les navigateurs et les moteurs de recherche retiennent la nouvelle adresse. Pour un nom qui a définitivement changé.',
  'Temporary redirect': 'Redirection temporaire',
  'Visitors are sent to the URL on every visit and nothing is remembered. For campaigns and maintenance pages.':
    "Les visiteurs sont envoyés vers l'URL à chaque visite et rien n'est retenu. Pour les campagnes et les pages de maintenance.",
  'The address bar keeps this name while a page shows the URL in a frame. Title, keywords and description describe that page.':
    "La barre d'adresse garde ce nom pendant qu'une page affiche l'URL dans un cadre. Le titre, les mots-clés et la description décrivent cette page.",
  'Unknown ({mode})': 'Inconnu ({mode})',
  'no type': 'sans type',
  'URL forward': 'Redirection URL',
  'The target URL is required': "L'URL cible est obligatoire",
  'A URL has no spaces': "Une URL ne contient pas d'espace",
  'A URL has at most {max} bytes': 'Une URL compte au plus {max} octets',
  'Type the URL in full, starting with https:// or http://': "Saisissez l'URL complète, en commençant par https:// ou http://",
  'Percent-encode < > " \' ` \\ { } | ^ in the URL': 'Encodez en pourcentage < > " \' ` \\ { } | ^ dans l\'URL',
  'The URL has no host name': "L'URL n'a pas de nom d'hôte",
  'The URL must not hold a user name or a password': "L'URL ne doit contenir ni nom d'utilisateur ni mot de passe",
  'Not a valid URL (for example https://www.example.com/)': 'URL invalide (par exemple https://www.example.com/)',
  '{label} has at most {max} characters': '{label} : {max} caractères au plus',
  '{label} is plain text, without < > " \' `': '{label} : texte simple, sans < > " \' `',
  'Type a name, or @ for the zone itself': 'Saisissez un nom, ou @ pour la zone elle-même',
  'Choose a permanent redirect, a temporary redirect or a frame':
    'Choisissez une redirection permanente, une redirection temporaire ou un cadre',
  'The title': 'Le titre',
  'The keywords': 'Les mots-clés',
  'The description': 'La description',
  '{name} already has a URL forward: a name has one, open it in the list to change it':
    '{name} a déjà une redirection URL : un nom en a une seule, ouvrez-la dans la liste pour la modifier',
  'Forwards answer HTTP and HTTPS: HTTPS redirect subscription active until {date}.':
    "Les redirections répondent en HTTP et en HTTPS : abonnement de redirection HTTPS actif jusqu'au {date}.",
  'Forwards answer HTTP and HTTPS: HTTPS redirect subscription active.':
    'Les redirections répondent en HTTP et en HTTPS : abonnement de redirection HTTPS actif.',
  'HTTPS redirect subscription active until {date}: forwards will answer HTTPS too.':
    "Abonnement de redirection HTTPS actif jusqu'au {date} : les redirections répondront aussi en HTTPS.",
  'HTTPS redirect subscription active: forwards will answer HTTPS too.':
    'Abonnement de redirection HTTPS actif : les redirections répondront aussi en HTTPS.',
  'HTTPS redirect subscription ordered, certificate not issued yet: forwards answer HTTP only for now.':
    "Abonnement de redirection HTTPS commandé, certificat pas encore émis : les redirections ne répondent qu'en HTTP pour l'instant.",
  'Forwards answer HTTP only: no HTTPS redirect subscription on this domain.':
    "Les redirections ne répondent qu'en HTTP : aucun abonnement de redirection HTTPS sur ce domaine.",
  'The HTTPS status of the forwards could not be read ({message}).':
    "Impossible de lire l'état HTTPS des redirections ({message}).",
  'The HTTPS status of the forwards could not be read.': "Impossible de lire l'état HTTPS des redirections.",

  // Small inputs and badges
  'Hosted at {provider}': 'Hébergée chez {provider}',
  'Not an available option': 'Option non disponible',
  'nothing to choose from yet': 'rien à choisir pour le moment',
  'Remove {value}': 'Retirer {value}',

  // Zone summaries (lib/zones.ts)
  '{n} managed': '{n} gérés',
  '{n} not managed': '{n} hors gate',
  'No record sets': 'Aucun enregistrement',

  // Folder filter (lib/folders.ts)
  '/ (no folder)': '/ (sans dossier)',
  '/** (every folder)': '/** (tous les dossiers)',
  '{glob} (below {folder})': '{glob} (sous {folder})',
};
