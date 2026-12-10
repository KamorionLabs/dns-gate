// French texts of the Kamorion layout (kpolicy).
export const kpolicy: Record<string, string> = {
  'Gate policy': 'Politique',
  'Roles come from the DNS Gate policy: it is versioned, and every change is a revision reviewed before it applies.':
    "Les rôles viennent de la politique DNS Gate : elle est versionnée, et chaque modification est une révision relue avant de s'appliquer.",
  'Set by the DNS Gate policy, versioned and reviewed.': 'Fixé par la politique DNS Gate, versionnée et revue.',
  'What each role can do': 'Ce que chaque rôle peut faire',
  'Compare roles': 'Comparer les rôles',
  'No role in the policy.': 'Aucun rôle dans les droits.',
  Can: 'Peut',
  Cannot: 'Ne peut pas',
  'Nothing another role can do': 'Rien de ce que peut un autre rôle',
  'Menu ⋯ to change a role, open zones or remove a member: the change becomes a revision, reviewed before it applies.':
    "Menu ⋯ pour changer un rôle, ouvrir des zones ou retirer un membre : la modification devient une révision, relue avant de s'appliquer.",
  Member: 'Membre',
  'Actions on {member}': 'Actions sur {member}',
  'Change role': 'Changer de rôle',
  'Open zones': 'Ouvrir des zones',
  'Set by a delegation: changed by its owner, not through revisions': 'Défini par une délégation : modifié par son propriétaire, pas par des révisions',
  'Configuration file': 'Fichier de configuration',
  config: 'config',
  'Members marked “config” come from the configuration file: they change through Git and a redeploy.':
    'Les membres marqués « config » viennent du fichier de configuration : ils se changent par Git et un redéploiement.',
  'This opens a policy proposal: change the role of the bindings of {member} in the draft, and the change applies once the revision is reviewed.':
    "Ceci ouvre une proposition de droits : changez le rôle des liaisons de {member} dans le brouillon, et la modification s'applique une fois la révision relue.",
  '{member} cannot reach {zones} yet. This opens a policy proposal: bind it to a role that covers them in the draft, and the change applies once the revision is reviewed.':
    "{member} n'accède pas encore à {zones}. Ceci ouvre une proposition de droits : liez-le dans le brouillon à un rôle qui couvre ces zones, et la modification s'applique une fois la révision relue.",
  'every name below the root': 'tous les noms sauf la racine',
  'the root': 'la racine',
  'one-label names': 'les noms à un niveau',
  '{verb} in the other zones': '{verb} dans les autres zones',
  '{verb} other record types ({types})': '{verb} les autres types ({types})',
  '{verb} other record types': "{verb} les autres types d'enregistrements",
  '{verb} at the root': '{verb} à la racine',
  '{verb} outside these names': '{verb} hors de ces noms',
  'This opens a policy proposal that removes {member} from its roles: you remove its bindings in the draft, and the change applies once the revision is reviewed.':
    "Ceci ouvre une proposition de droits qui retire {member} de ses rôles : vous retirez ses liaisons dans le brouillon, et la modification s'applique une fois la révision relue.",
  Continue: 'Continuer',
  'No group or identity is bound to a role.': "Aucun groupe ni aucune identité n'est lié à un rôle.",
  'Also bound in the configuration file or by a delegation: a revision cannot remove it entirely':
    'Aussi lié dans le fichier de configuration ou par une délégation : une révision ne peut pas le retirer entièrement',
  'AWS IAM role of a pipeline': "Rôle IAM AWS d'un pipeline",
  'Who can sign in or call the gate, with their role and team.': 'Qui peut se connecter ou appeler le gate, avec son rôle et son équipe.',
  'Set in the gate configuration (Terraform): changed there, not here': 'Défini dans la configuration du gate (Terraform) : se change là-bas, pas ici',
  'What each role allows. Open a role for the detail.': 'Ce que chaque rôle permet. Dépliez un rôle pour le détail.',
};
