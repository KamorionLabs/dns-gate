// French texts of the Kamorion layout (kteams).
export const kteams: Record<string, string> = {
  'Who manages what': 'Qui gère quoi',
  'Every record set belongs to a team, and only its members can change it. Handing record sets to another team does not change the DNS answer.':
    "Chaque enregistrement appartient à une équipe, et seuls ses membres peuvent le modifier. Transférer un enregistrement à une autre équipe ne change pas la réponse DNS.",
  'What the team can do': "Ce que l'équipe peut faire",
  'Its record sets, by zone': 'Ses enregistrements, par zone',
  'Number of record sets the team owns in each zone, out of the zone total.':
    "Nombre d'enregistrements dont l'équipe est propriétaire dans chaque zone, sur le total de la zone.",
  'Show the other zone': "Voir l'autre zone",
  'Show the {n} other zones': 'Voir les {n} autres zones',
  'Hide the other zones': 'Masquer les autres zones',
  '{n} right of {total}': '{n} droit sur {total}',
  '{n} rights of {total}': '{n} droits sur {total}',

  // capabilities.ts
  'Read records': 'Lire les enregistrements',
  'Write records': 'Écrire les enregistrements',
  'Write URL forwards': "Écrire les redirections d'URL",
  'Manage DNSSEC and zone settings': 'Gérer DNSSEC et les réglages de zone',
  'Approve transfers between teams': 'Approuver les transferts entre équipes',
  'Browse zones in this console': 'Parcourir les zones dans cette console',
  '+{n}': '+{n}',
  'every name': 'tous les noms',
  'the zone apex': 'la racine',
  'every name below the apex': 'tous les noms sauf la racine',
  'names one level below the apex': 'les noms à un niveau',
  'names under {suffix}': 'les noms sous {suffix}',
  'names starting with {prefix}': 'les noms commençant par {prefix}',
  '{n} zones of {total}': '{n} zones sur {total}',
  'folder {name}': 'dossier {name}',
  'The zones of the team could not be read.': "Les zones de l'équipe n'ont pas pu être lues.",
  'team {name}': 'équipe {name}',
  ' · yours': ' · la vôtre',

  // Team cards, editor and transfer requests.
  'Edit name, logo and description': 'Modifier le nom, le logo et la description',
  'Edit team {name}': "Modifier l'équipe {name}",
  Rights: 'Droits',
  '{pct}% of the rights of the gate': '{pct} % des droits du gate',
  '{n} of the {total} rights of the gate. The team may:': "{n} des {total} droits du gate. L'équipe peut :",
  'Where the members come from': "D'où viennent les membres",
  group: 'groupe',
  pipeline: 'pipeline',
  'Groups of the sign-in directory (AWS IAM Identity Center) and IAM roles of the pipelines. They are declared in the gate configuration, kept in Terraform: they change through a Terraform change, not here.':
    "Groupes de l'annuaire de connexion (AWS IAM Identity Center) et rôles IAM des pipelines. Ils sont déclarés dans la configuration du gate, tenue dans Terraform : on les change par une modification Terraform, pas ici.",
  'Lowercase letters, digits and dashes only.': 'Minuscules, chiffres et tirets uniquement.',
  'A team already has this name.': 'Une équipe porte déjà ce nom.',
  'This image could not be read: pick a PNG, JPEG or WebP file.': "Cette image n'a pas pu être lue : choisissez un fichier PNG, JPEG ou WebP.",
  'The change becomes a policy revision: it applies once reviewed and activated, and the journal keeps it.':
    'La modification devient une révision de la politique : elle s’applique une fois relue et activée, et le journal la garde.',
  Identifier: 'Identifiant',
  'Used by the policy and the API; it cannot change later.': "Utilisé par la politique et l'API ; il ne pourra plus changer.",
  'Display name': 'Nom affiché',
  'What the team looks after': "Ce dont l'équipe s'occupe",
  Logo: 'Logo',
  'Change the image': "Changer l'image",
  'Choose an image': 'Choisir une image',
  'PNG, JPEG or WebP; it is resized to a small square.': 'PNG, JPEG ou WebP ; elle est réduite en petit carré.',
  'Groups of the policy. What the team may do comes from the roles bound to it, set in the policy.':
    "Groupes de la politique. Ce que l'équipe peut faire vient des rôles qui lui sont liés, définis dans la politique.",
  'The policy has no group yet: add members in the policy afterwards.': "La politique n'a pas encore de groupe : ajoutez les membres dans la politique ensuite.",
  'Transfer requests': 'Demandes de transfert',
  'Requests from a team, such as the IT team, to take over record sets of another team. Approve or refuse the ones waiting for you: a transfer changes who manages the records, never the DNS answer.':
    "Les demandes d'une équipe, l'équipe IT par exemple, pour reprendre des enregistrements d'une autre équipe. Approuvez ou refusez celles qui vous attendent : un transfert change qui gère les enregistrements, jamais la réponse DNS.",
  'Who may approve a transfer': 'Qui peut approuver un transfert',
  'Approved transfers': 'Approuvés',
  'Refused or expired': 'Refusés',
};
