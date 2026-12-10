// French texts of the Kamorion layout (kjournal).
export const kjournal: Record<string, string> = {
  'Revert the change': 'Annuler le changement',
  'Stages the inverse change in the zone, for the usual review before it is applied':
    "Prépare le changement inverse dans la zone, à relire comme d'habitude avant de l'appliquer",
  'A record set changed since this change: open the zone and edit it there.':
    "Un enregistrement a changé depuis : ouvrez la zone et modifiez-le là.",
  'This zone is no longer managed by the gate.': "Cette zone n'est plus gérée par le gate.",
  Detected: 'Détecté',
  'Everything that happened on the zones: changes, adoptions, transfers between teams and refusals.':
    "Tout ce qui s'est passé sur les zones : changements, adoptions, transferts entre équipes et refus.",
  'Kind of event': "Type d'événement",
  Everything: 'Tout',
  'Record changes': 'Changements',
  'Adoptions and transfers': 'Adoptions et transferts',
  'Refusals and failures': 'Refus et échecs',
  'Outside the gate': 'Hors gate',
  'What a change outside the gate is': "Qu'est-ce qu'une modification hors gate ?",
  'This record was changed directly at the DNS provider (the AWS console, another tool), without going through the gate. The gate found it during its periodic check and blocks writes on it until an administrator adopts it again.':
    "Cet enregistrement a été modifié directement chez l'hébergeur DNS (console AWS, autre outil), sans passer par le gate. Le gate l'a repéré lors de sa vérification périodique et bloque les modifications dessus jusqu'à ce qu'un administrateur le ré-adopte.",
  'Detected on {at}': 'Détecté le {at}',
  Addition: 'Ajout',
  Modification: 'Modification',
  Deletion: 'Suppression',
  'Change outside the gate': 'Modification hors gate',
  Failure: 'Échec',
  'Request {id}': 'Requête {id}',
  'TTL: {from} → {to}': 'TTL : {from} → {to}',
  'type: {from} → {to}': 'type : {from} → {to}',
  '+ {n} more': '+ {n} autres',
  '+ {n} more changes': '+ {n} autres changements',
};
