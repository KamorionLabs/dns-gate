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
};
