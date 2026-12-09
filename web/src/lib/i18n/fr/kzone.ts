// French texts of the Kamorion layout (kzone).
export const kzone: Record<string, string> = {
  'DNS zone': 'Zone DNS',
  'Copy the name': 'Copier le nom',
  'Actions of {host} {type}': 'Actions de {host} {type}',
  'About the status {status}': 'À propos du statut {status}',
  '{n} record sets · {m} managed by the gate': '{n} enregistrements · {m} gérés par le gate',
  'Search a name or a value': 'Rechercher un nom ou une valeur',
  'Drifted records': 'Modifiés hors gate',
  'Technical names starting with _ followed by 32 characters, created to validate certificates. Hidden to lighten the list.':
    'Noms techniques en _ suivis de 32 caractères, créés pour valider les certificats. Masqués pour alléger la liste.',
  'Certificate validations ({n})': 'Validations de certificat ({n})',
  'More actions': "Plus d'actions",
  Content: 'Contenu',
  root: 'racine',
  '+ {n} more values': '+ {n} autres valeurs',
  'AWS alias': 'alias AWS',
  'Route 53 alias: points to an AWS resource (CloudFront, ALB) instead of a value.':
    "Alias Route 53 : pointe vers une ressource AWS (CloudFront, ALB) au lieu d'une valeur.",
  'outside the gate': 'hors gate',
  'Exists at {provider} but was never created or adopted through DNS Gate. Nobody can change it here until an administrator adopts it.':
    "Existe chez {provider} mais n'a jamais été créé ni adopté par DNS Gate. Personne ne peut le modifier ici tant qu'un administrateur ne l'a pas adopté.",
  'deleted outside the gate': 'supprimé hors gate',
  protected: 'protégé',
  pending: 'en attente',
  'Who can change it': 'Qui peut le modifier',
  '1 role': '1 rôle',
  '{n} roles': '{n} rôles',
  '1 change': '1 changement',
  '{n} changes': '{n} changements',
  'Name servers and public resolvers': 'Serveurs de la zone et résolveurs publics',
};
