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
  'Set in the configuration file: changed through Git and a redeploy': 'Défini dans le fichier de configuration : modifié par Git et un redéploiement',
  'This opens a policy proposal that removes {member} from its roles: you remove its bindings in the draft, and the change applies once the revision is reviewed.':
    "Ceci ouvre une proposition de droits qui retire {member} de ses rôles : vous retirez ses liaisons dans le brouillon, et la modification s'applique une fois la révision relue.",
  Continue: 'Continuer',
  'No group or identity is bound to a role.': "Aucun groupe ni aucune identité n'est lié à un rôle.",
  'Also bound in the configuration file or by a delegation: a revision cannot remove it entirely':
    'Aussi lié dans le fichier de configuration ou par une délégation : une révision ne peut pas le retirer entièrement',
};
