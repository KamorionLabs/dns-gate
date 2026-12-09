export const teams: Record<string, string> = {
  // Kinds of team and transfer statuses (lib/teams.ts)
  Declared: 'Déclarée',
  'Not declared': 'Non déclarée',
  Derived: 'Dérivée',
  'From a claim': "Issue d'un claim",
  'Store only': 'Stockage seul',
  'Declared in the teams block of the policy, with its members.': 'Déclarée dans le bloc teams de la politique, avec ses membres.',
  'Named by a binding or a virtual key but not declared: the gate declares it on its own until the policy has a teams block.':
    "Nommée par un binding ou une clé virtuelle sans être déclarée : le gate la déclare de lui-même tant que la politique n'a pas de bloc teams.",
  'Derived from a claim of each identity (team_from): one team per value.': "Dérivée d'un claim de chaque identité (team_from) : une équipe par valeur.",
  'Taken from the team claim of an issuer.': "Tirée du claim d'équipe d'un émetteur.",
  'Owns record sets, but no binding, virtual key or declaration names it: nobody can change them until they are transferred or the team is renamed.':
    "Possède des enregistrements, mais aucun binding, clé virtuelle ni déclaration ne la nomme : personne ne peut les modifier avant leur transfert ou le renommage de l'équipe.",
  'Waiting for approval': "En attente d'approbation",
  'Being applied': "En cours d'application",
  Applied: 'Appliqué',
  Rejected: 'Refusé',
  Expired: 'Expiré',
  Failed: 'En échec',

  // Team origin, dates, ownership
  'Declared in the managed policy': 'Déclarée dans la politique gérée',
  'Declared in the configuration file': 'Déclarée dans le fichier de configuration',
  'Referenced by the policy, not declared': 'Citée par la politique, non déclarée',
  'Derived from claim {claim}': 'Dérivée du claim {claim}',
  'Derived from a claim': "Dérivée d'un claim",
  'Team claim of issuer {issuer}': "Claim d'équipe de l'émetteur {issuer}",
  'Team claim of an issuer': "Claim d'équipe d'un émetteur",
  'Found in the ownership store only': 'Présente seulement dans le stockage des propriétaires',
  '{a} and {b}': '{a} et {b}',
  'Deleted recently: reserved for your team {team} until {date}.': "Supprimé récemment : réservé à votre équipe {team} jusqu'au {date}.",
  'Deleted recently: reserved for team {team} until {date}. Only that team can create or adopt it again; others ask for a transfer.':
    "Supprimé récemment : réservé à l'équipe {team} jusqu'au {date}. Seule cette équipe peut le recréer ou l'adopter ; les autres demandent un transfert.",
  'This zone is not managed by the gate: nobody owns its record sets and the gate changes none of them.':
    "Cette zone est hors gate : ses enregistrements n'appartiennent à personne et le gate n'en modifie aucun.",
  'Not managed by the gate.': 'Hors gate.',
  'Not managed by the gate: no team owns it until someone adopts it.': "Hors gate : aucune équipe ne le possède tant que personne ne l'adopte.",
  'Managed by the gate, without owner team.': 'Géré par le gate, sans équipe propriétaire.',
  'Managed by the gate, without owner team: it cannot be changed here.': 'Géré par le gate, sans équipe propriétaire : il ne peut pas être modifié ici.',
  'Owned by your team {team}: you can change it.': 'Appartient à votre équipe {team} : vous pouvez le modifier.',
  'Owned by your team {team}.': 'Appartient à votre équipe {team}.',
  '(your teams: {teams})': '(vos équipes : {teams})',
  'Owned by team {team}: you are not a member{yours}, so only its members can change it. If it should belong to another team, request a transfer.':
    "Appartient à l'équipe {team} : vous n'en êtes pas membre{yours}, seuls ses membres peuvent donc le modifier. S'il doit appartenir à une autre équipe, demandez un transfert.",

  // Team of a plan
  'These changes touch record sets of your teams {teams}: they are made for all your teams, and new record sets go to your default team {team}.':
    'Ces changements touchent des enregistrements de vos équipes {teams} : ils sont faits pour toutes vos équipes, et les nouveaux enregistrements reviennent à votre équipe par défaut {team}.',
  'These changes touch record sets of your teams {teams}: they are made for all your teams.':
    'Ces changements touchent des enregistrements de vos équipes {teams} : ils sont faits pour toutes vos équipes.',
  'Made for team {team}, the team of the record sets you change; new record sets go to it too.':
    "Fait pour l'équipe {team}, celle des enregistrements que vous modifiez ; les nouveaux enregistrements lui reviennent aussi.",
  'Made for team {team}, the team of the record sets you change.': "Fait pour l'équipe {team}, celle des enregistrements que vous modifiez.",
  'Made for team {team}, the team the deleted record set is reserved for; new record sets go to it too.':
    "Fait pour l'équipe {team}, celle à qui l'enregistrement supprimé est réservé ; les nouveaux enregistrements lui reviennent aussi.",
  'Made for team {team}, the team the deleted record set is reserved for.': "Fait pour l'équipe {team}, celle à qui l'enregistrement supprimé est réservé.",
  'New record sets will be owned by team {team}.': "Les nouveaux enregistrements appartiendront à l'équipe {team}.",

  // Approval rules
  'another person than the requester, under any identity,': "une personne autre que le demandeur, quelle que soit l'identité utilisée,",
  'someone, the requester included,': "quelqu'un, demandeur compris,",
  'someone (another person than the requester when the gate requires a second approver)':
    "quelqu'un (une personne autre que le demandeur si le gate exige un second approbateur)",
  '{who} who, for every record set of the request, may write it through the roles of team {team} or holds {action} on it':
    "{who} qui, pour chaque enregistrement de la demande, peut l'écrire via les rôles de l'équipe {team} ou détient {action} dessus",
  '{who} who, for every record set of the request, may write it through the roles of the owner team or holds {action} on it':
    "{who} qui, pour chaque enregistrement de la demande, peut l'écrire via les rôles de l'équipe propriétaire ou détient {action} dessus",
  '{who} holding policy.approve, and {action} on every record set of the team':
    "{who} qui détient policy.approve, et {action} sur chaque enregistrement de l'équipe",
  'Pipelines and API keys do not approve unless the gate allows machine approvers.':
    "Les pipelines et les clés API n'approuvent pas, sauf si le gate autorise les approbateurs machines.",
  'Approved: the gate renames the team in the background, zone by zone; it takes a few minutes.':
    "Approuvé : le gate renomme l'équipe en arrière-plan, zone par zone ; cela prend quelques minutes.",
  'Approved: the gate is applying it, and retries on its own while the zone is locked or the provider or store is unavailable.':
    "Approuvé : le gate l'applique, et réessaie de lui-même tant que la zone est verrouillée ou que le fournisseur ou le stockage est indisponible.",
  'You requested it and may approve it yourself: the gate does not require a second approver. You can also withdraw it.':
    "Vous l'avez demandé et pouvez l'approuver vous-même : le gate n'exige pas de second approbateur. Vous pouvez aussi le retirer.",
  'You can approve it: you hold policy.approve and did not request it. The gate also checks that you hold {action} on every record set of team {team} when you approve.':
    "Vous pouvez l'approuver : vous détenez policy.approve et ne l'avez pas demandé. À l'approbation, le gate vérifie aussi que vous détenez {action} sur chaque enregistrement de l'équipe {team}.",
  'You can approve it: you hold policy.approve. The gate also checks that you hold {action} on every record set of team {team} when you approve.':
    "Vous pouvez l'approuver : vous détenez policy.approve. À l'approbation, le gate vérifie aussi que vous détenez {action} sur chaque enregistrement de l'équipe {team}.",
  'You requested this rename: {rule} must approve it. You can withdraw it.':
    "Vous avez demandé ce renommage : il doit être approuvé par {rule}. Vous pouvez le retirer.",
  'Approval needs {rule}.': "L'approbation requiert {rule}.",
  'You can approve it: for every record set of the request, you may write it through team {team} or hold {action} on it.':
    "Vous pouvez l'approuver : pour chaque enregistrement de la demande, vous pouvez l'écrire via l'équipe {team} ou détenez {action} dessus.",
  'You can approve it as a holder of {action} on every record set of the request.':
    "Vous pouvez l'approuver en tant que détenteur de {action} sur chaque enregistrement de la demande.",
  'You requested it: {rule} must approve it. You can withdraw it.': "Vous l'avez demandé : il doit être approuvé par {rule}. Vous pouvez le retirer.",
  'you lack that right on one of its record sets': "vous n'avez pas ce droit sur l'un de ses enregistrements",
  'you lack that right on one of its record sets, asked for it under another identity, or your sign-in does not tell the gate who you are':
    "vous n'avez pas ce droit sur l'un de ses enregistrements, vous l'avez demandé sous une autre identité, ou votre connexion ne dit pas au gate qui vous êtes",
  'You cannot approve it: {why}.': "Vous ne pouvez pas l'approuver : {why}.",
  'Approved, not applied yet: {message}. The gate retries it on its own; nothing more to do.':
    "Approuvé, pas encore appliqué : {message}. Le gate réessaie de lui-même ; rien d'autre à faire.",
  'The gate requires a second approver: the request cannot be applied by the person who makes it. Ask for it without applying it.':
    "Le gate exige un second approbateur : la demande ne peut pas être appliquée par la personne qui la fait. Demandez-la sans l'appliquer.",
  'Not applied: {error}. Nothing moved; ask for a new transfer if it is still needed.':
    "Non appliqué : {error}. Rien n'a bougé ; demandez un nouveau transfert s'il est toujours nécessaire.",
  'This request expired before it was decided: ask for a new one.': "Cette demande a expiré avant d'être tranchée : faites-en une nouvelle.",
  '{message}: it was decided meanwhile.': '{message} : elle a été tranchée entre-temps.',

  // Transfer selection and rights
  '{name} is not managed by the gate: adopt it instead.': '{name} est hors gate : adoptez-le plutôt.',
  '{name} is pending: it must be settled before a transfer.': "{name} est en attente : il doit être régularisé avant un transfert.",
  '{name} is drifted: it must be settled before a transfer.': '{name} est modifié hors gate : il doit être régularisé avant un transfert.',
  '{name} is not owned by a team.': "{name} n'appartient à aucune équipe.",
  'A transfer moves the record sets of one team: {name} belongs to {team}, not {from}.':
    "Un transfert déplace les enregistrements d'une seule équipe : {name} appartient à {team}, pas à {from}.",
  'Requesting a transfer needs {write} or {approve} on this zone.': 'Demander un transfert requiert {write} ou {approve} sur cette zone.',
  'You are not a member of team {team}: the record sets can only move to one of your teams, through which you must be allowed to write them.':
    "Vous n'êtes pas membre de l'équipe {team} : les enregistrements ne peuvent aller qu'à l'une de vos équipes, qui doit vous permettre de les écrire.",
  'team = {prefix}lowercased capture of {claim} ~ /{regex}/ (one team per identity)':
    'équipe = {prefix}capture en minuscules de {claim} ~ /{regex}/ (une équipe par identité)',

  // Teams list
  'Who owns the record sets': 'À qui appartiennent les enregistrements',
  'Every record set written or adopted through the gate belongs to a team, and only its members change it.':
    'Chaque enregistrement écrit ou adopté via le gate appartient à une équipe, et seuls ses membres le modifient.',
  'Teams are declared in the policy.': 'Les équipes sont déclarées dans la politique.',
  'The policy has no teams block yet: the teams it names are declared on their own.':
    "La politique n'a pas encore de bloc teams : les équipes qu'elle nomme sont déclarées d'elles-mêmes.",
  'Teams could not be loaded': "Impossible de charger les équipes",
  'Search teams': 'Rechercher des équipes',
  'Team, description, role': 'Équipe, description, rôle',
  'My teams only': 'Mes équipes seulement',
  teams: 'équipes',
  'record sets owned in the zones you can read': 'enregistrements possédés dans les zones que vous pouvez lire',
  'No team matches': 'Aucune équipe ne correspond',
  'You are not a member of a team matching this search.': "Vous n'êtes membre d'aucune équipe correspondant à cette recherche.",
  'Try another search.': 'Essayez une autre recherche.',
  'Open team {name}': "Ouvrir l'équipe {name}",
  'You are a member of this team': 'Vous êtes membre de cette équipe',
  'Your default team': 'Votre équipe par défaut',
  'Your team': 'Votre équipe',
  'No role': 'Aucun rôle',
  '{n} API key': '{n} clé API',
  '{n} API keys': '{n} clés API',
  'record set': 'enregistrement',
  'record sets': 'enregistrements',
  'No record set': 'Aucun enregistrement',

  // Team page
  'No team is named {team}.': "Aucune équipe ne s'appelle {team}.",
  'Choose the new team and say why: the journal keeps it.': 'Choisissez la nouvelle équipe et dites pourquoi : le journal le conserve.',
  'All teams': 'Toutes les équipes',
  Team: 'Équipe',
  'This team could not be loaded': 'Impossible de charger cette équipe',
  'Record sets': 'Enregistrements',
  'The team owns no record set in the zones you can read.': "L'équipe ne possède aucun enregistrement dans les zones que vous pouvez lire.",
  ', and': ', et',
  'deleted recently and still reserved for the team': "supprimés récemment et encore réservés à l'équipe",
  Zone: 'Zone',
  Reserved: 'Réservés',
  'Deleted recently: only this team may create them again until the reservation expires':
    "Supprimés récemment : seule cette équipe peut les recréer jusqu'à la fin de la réservation",
  'No binding or API key names this team: its members get no role from it.':
    "Aucun binding ni clé API ne nomme cette équipe : ses membres n'en tirent aucun rôle.",
  "What each role allows per zone is shown to the team's members and to policy readers.":
    "Ce que chaque rôle permet par zone est montré aux membres de l'équipe et aux lecteurs de la politique.",
  'API keys acting for the team:': "Clés API agissant pour l'équipe :",
  Members: 'Membres',
  Identities: 'Identités',
  'The team declares no member.': "L'équipe ne déclare aucun membre.",
  'Members are shown to policy readers.': 'Les membres sont montrés aux lecteurs de la politique.',
  'Nobody: no binding, API key or declaration names this team.': 'Personne : aucun binding, clé API ni déclaration ne nomme cette équipe.',
  'Members come from the bindings and claims that name the team.': "Les membres viennent des bindings et des claims qui nomment l'équipe.",
  'Pending transfers': 'Transferts en attente',
  'All transfers': 'Tous les transferts',
  'No transfer from or to this team is waiting.': "Aucun transfert depuis ou vers cette équipe n'est en attente.",
  'To move record sets of this team, select them in their zone, then Transfer.':
    'Pour déplacer des enregistrements de cette équipe, sélectionnez-les dans leur zone, puis Transférer.',
  Rename: 'Renommage',
  'Moves every record set and reservation of team {team}, in every zone, to another team. It must be approved by {rule}: you may approve it yourself, then the gate applies it in the background within a few minutes. The policy still names {team}: change its bindings in a policy revision too.':
    "Déplace chaque enregistrement et chaque réservation de l'équipe {team}, dans toutes les zones, vers une autre équipe. Il doit être approuvé par {rule} : vous pouvez l'approuver vous-même, puis le gate l'applique en arrière-plan en quelques minutes. La politique nomme toujours {team} : modifiez aussi ses bindings dans une révision de la politique.",
  'Moves every record set and reservation of team {team}, in every zone, to another team. It must be approved by {rule}, then the gate applies it in the background within a few minutes. The policy still names {team}: change its bindings in a policy revision too.':
    "Déplace chaque enregistrement et chaque réservation de l'équipe {team}, dans toutes les zones, vers une autre équipe. Il doit être approuvé par {rule}, puis le gate l'applique en arrière-plan en quelques minutes. La politique nomme toujours {team} : modifiez aussi ses bindings dans une révision de la politique.",
  'Rename {team}…': 'Renommer {team}…',
  'New team': 'Nouvelle équipe',
  'team name': "nom de l'équipe",
  Why: 'Motif',
  'Reorganisation, pipeline replaced…': 'Réorganisation, pipeline remplacé…',
  'Sending…': 'Envoi…',
  'Rename now': 'Renommer maintenant',
  'Ask for approval': "Demander l'approbation",
  'Ask for the rename': 'Demander le renommage',
  Cancel: 'Annuler',

  // Transfers list
  'Ownership transfers': 'Transferts de propriété',
  'Moving record sets to another team is asked for, then approved by someone, the requester included, who for every record set of the request may write it through the roles of the owner team or holds dns.ownership.approve on it. The gate does not require a second approver: whoever asks may apply it at once, and the journal keeps both steps. A team rename needs {rule}.':
    "Déplacer des enregistrements vers une autre équipe se demande, puis s'approuve par quelqu'un, demandeur compris, qui pour chaque enregistrement de la demande peut l'écrire via les rôles de l'équipe propriétaire ou détient dns.ownership.approve dessus. Le gate n'exige pas de second approbateur : qui demande peut appliquer aussitôt, et le journal garde les deux étapes. Un renommage d'équipe requiert {rule}.",
  'Moving record sets to another team takes two people: someone asks, then another person approves who, for every record set of the request, may write it through the roles of the owner team or holds dns.ownership.approve on it. Nobody approves their own request, even under another identity, and only people approve, not pipelines. A team rename needs {rule}.':
    "Déplacer des enregistrements vers une autre équipe demande deux personnes : quelqu'un demande, puis une autre personne approuve, qui pour chaque enregistrement de la demande peut l'écrire via les rôles de l'équipe propriétaire ou détient dns.ownership.approve dessus. Personne n'approuve sa propre demande, même sous une autre identité, et seules des personnes approuvent, pas des pipelines. Un renommage d'équipe requiert {rule}.",
  'Moving record sets to another team is asked for, then approved by {who}. A team rename needs {rule}.':
    "Déplacer des enregistrements vers une autre équipe se demande, puis s'approuve par {who}. Un renommage d'équipe requiert {rule}.",
  'Transfer status': 'Statut du transfert',
  'Show every zone': 'Afficher toutes les zones',
  'Transfers could not be loaded': 'Impossible de charger les transferts',
  'Nothing here': 'Rien ici',
  'No transfer is waiting for approval. Ask for one from a zone: select record sets of a team, then Transfer.':
    "Aucun transfert n'attend d'approbation. Demandez-en un depuis une zone : sélectionnez des enregistrements d'une équipe, puis Transférer.",
  'No transfer with this status.': 'Aucun transfert avec ce statut.',
  '{n} waiting for your decision.': '{n} en attente de votre décision.',
  'None of them waits for your decision.': "Aucun n'attend votre décision.",
  'Loading…': 'Chargement…',
  'Show older transfers': 'Afficher les transferts plus anciens',
  'Ownership transfers between teams': 'Transferts de propriété entre équipes',
  Transfers: 'Transferts',
  '{n} waiting for your decision': '{n} en attente de votre décision',

  // Transfer item and page
  'Rename: every record set, every zone': 'Renommage : tous les enregistrements, toutes les zones',
  '{n} record set in {zone}': '{n} enregistrement dans {zone}',
  '{n} record sets in {zone}': '{n} enregistrements dans {zone}',
  'Open transfer {id}': 'Ouvrir le transfert {id}',
  'Approved by the person who asked for it: the gate does not require a second approver':
    "Approuvé par la personne qui l'a demandé : le gate n'exige pas de second approbateur",
  'Self-approved': 'Auto-approuvé',
  asked: 'a demandé',
  rejected: 'a refusé',
  decided: 'a tranché',
  expires: 'expire',
  'retrying: {error}': 'nouvel essai : {error}',
  'Say why you reject it: the requester will read it.': 'Dites pourquoi vous le refusez : le demandeur le lira.',
  'Approved: the gate renames the team in the background, zone by zone, within a few minutes. Come back to this page to see the result.':
    "Approuvé : le gate renomme l'équipe en arrière-plan, zone par zone, en quelques minutes. Revenez sur cette page pour voir le résultat.",
  Transfer: 'Transfert',
  'This transfer could not be loaded': 'Impossible de charger ce transfert',
  'Rename: every record set and reservation of team {from}, in every managed zone, moves to {to}.':
    "Renommage : chaque enregistrement et chaque réservation de l'équipe {from}, dans toutes les zones gérées par le gate, passe à {to}.",
  'record set in': 'enregistrement dans',
  'record sets in': 'enregistrements dans',
  'transfer id': 'identifiant du transfert',
  'Deleted recently: the reservation for the team moves': "Supprimé récemment : c'est la réservation de l'équipe qui est déplacée",
  Reservation: 'Réservation',
  'Approval moves them at once, if none changed since the request; otherwise the transfer fails and nothing moves.':
    "L'approbation les déplace aussitôt, si aucun n'a changé depuis la demande ; sinon le transfert échoue et rien ne bouge.",
  'The policy still names team {team}: change its bindings in a policy revision too.':
    "La politique nomme toujours l'équipe {team} : modifiez aussi ses bindings dans une révision de la politique.",
  Decision: 'Décision',
  'withdrew it': "l'a retiré",
  'rejected it': "l'a refusé",
  'approved it (self-approved)': "l'a approuvé (auto-approuvé)",
  'approved it': "l'a approuvé",
  'Applied: {n} moved to team {team}': "Appliqué : {n} déplacés vers l'équipe {team}",
  'Not applied: {error}': 'Non appliqué : {error}',
  'the record sets changed since the request': 'les enregistrements ont changé depuis la demande',
  'Being applied to team {team}': "En cours d'application vers l'équipe {team}",
  'Last attempt: {error}': 'Dernier essai : {error}',
  'The gate renames the team in the background, zone by zone, within a few minutes; it retries on its own if a zone is busy.':
    "Le gate renomme l'équipe en arrière-plan, zone par zone, en quelques minutes ; il réessaie de lui-même si une zone est occupée.",
  'The gate retries on its own while the zone is locked or the provider or store is unavailable, for a day, then marks it failed.':
    "Le gate réessaie de lui-même pendant un jour tant que la zone est verrouillée ou que le fournisseur ou le stockage est indisponible, puis le marque en échec.",
  'without a decision': 'sans décision',
  Comment: 'Commentaire',
  '(required to reject)': '(obligatoire pour refuser)',
  'What you checked, or why not': "Ce que vous avez vérifié, ou pourquoi non",
  'Why you withdraw it': 'Pourquoi vous le retirez',
  'Approving…': 'Approbation…',
  'Approve it yourself': "L'approuver vous-même",
  'Approve and move': 'Approuver et déplacer',
  Withdraw: 'Retirer',
  Reject: 'Refuser',

  // Transfer panel
  'Choose the team and say why: the approver reads it.': "Choisissez l'équipe et dites pourquoi : l'approbateur le lit.",
  'Choose the team and say why: the journal keeps it.': "Choisissez l'équipe et dites pourquoi : le journal le conserve.",
  '{message}. The request may have been created without being approved: check the transfers of this zone.':
    '{message}. La demande a pu être créée sans être approuvée : vérifiez les transferts de cette zone.',
  'Transfer record sets': 'Transférer des enregistrements',
  'Transfer to another team': 'Transfert vers une autre équipe',
  Transferred: 'Transféré',
  '{n} moved to team': "{n} déplacés vers l'équipe",
  ', approved by you (self-approved)': ', approuvé par vous (auto-approuvé)',
  'The journal keeps the request and its approval.': 'Le journal garde la demande et son approbation.',
  'Approved, being applied': "Approuvé, en cours d'application",
  'The gate applies it on its own as soon as the zone is free.': "Le gate l'applique de lui-même dès que la zone est libre.",
  'Not applied': 'Non appliqué',
  'Request sent': 'Demande envoyée',
  'Nothing moved yet. It must be approved by {who}. It expires if nobody decides in time.':
    "Rien n'a encore bougé. La demande doit être approuvée par {who}. Elle expire si personne ne tranche à temps.",
  'Open the request': 'Ouvrir la demande',
  ' to follow it or withdraw it.': ' pour la suivre ou la retirer.',
  Close: 'Fermer',
  'From team': "Depuis l'équipe",
  '{n} record set': '{n} enregistrement',
  '{n} record sets': '{n} enregistrements',
  'To team': "Vers l'équipe",
  'No team to move them to: you can only move them to one of your teams, and you have no other.':
    "Aucune équipe de destination : vous ne pouvez les déplacer que vers l'une de vos équipes, et vous n'en avez pas d'autre.",
  '(your team)': '(votre équipe)',
  'The site moves to its own pipeline, records first adopted by the wrong team…': 'Le site passe sur son propre pipeline, enregistrements adoptés par la mauvaise équipe…',
  'Approval comes from {who}. On approval the record sets move at once, if none changed since this request.':
    "L'approbation vient de {who}. À l'approbation, les enregistrements sont déplacés aussitôt, si aucun n'a changé depuis cette demande.",
  'The gate does not require a second approver: you may apply it yourself now.':
    "Le gate n'exige pas de second approbateur : vous pouvez l'appliquer vous-même dès maintenant.",
  'Transfers of {zone}': 'Transferts de {zone}',
  'Propose and apply': 'Proposer et appliquer',
  'Ask for the transfer': 'Demander le transfert',
};
