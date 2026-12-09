export const connect: Record<string, string> = {
  // ConnectView
  Connect: 'Connecter',
  'Use the gate from your assistant, Terraform or scripts': 'Utiliser la passerelle depuis votre assistant, Terraform ou vos scripts',
  'Every snippet below is filled in for this gate. You sign in as yourself: the gate applies your permissions, nothing more.':
    'Chaque extrait ci-dessous est prérempli pour cette passerelle. Vous vous connectez en votre nom : la passerelle applique vos droits, rien de plus.',
  'Connection details could not be loaded': 'Impossible de charger les informations de connexion',
  Tool: 'Outil',
  'Connected applications': 'Applications connectées',
  Recommended: 'Recommandé',
  Disabled: 'Désactivé',
  'Read and write': 'Lecture et écriture',
  'Read-only': 'Lecture seule',
  'The MCP server is disabled on this gate. Administrators enable it with {key}.':
    'Le serveur MCP est désactivé sur cette passerelle. Les administrateurs l’activent avec {key}.',
  'Read-only: assistants can look up zones, records and the journal, not change them.':
    'Lecture seule : les assistants peuvent consulter les zones, les enregistrements et le journal, sans les modifier.',
  'Assistants can change records, always through a plan then an apply, and only records your teams own.':
    'Les assistants peuvent modifier les enregistrements, toujours par un plan puis son application, et seulement ceux de vos équipes.',
  'One command. Claude Code runs the helper on every connection and again on a 401 or 403, so the token never goes stale.':
    'Une seule commande. Claude Code lance la commande d’aide à chaque connexion et de nouveau sur un 401 ou un 403 : le jeton n’expire jamais en cours d’usage.',
  'Install the {azure} and {jq}.': 'Installez {azure} et {jq}.',
  "Sign in to the gate's tenant:": 'Connectez-vous au tenant de la passerelle :',
  'login command': 'commande de connexion',
  'Install {jq} and a command that prints an access token of {issuer} on stdout.':
    'Installez {jq} et une commande qui affiche sur la sortie standard un jeton d’accès de {issuer}.',
  'the gate issuer': 'l’émetteur de la passerelle',
  'Add the server:': 'Ajoutez le serveur :',
  'Add the server, replacing {command}:': 'Ajoutez le serveur, en remplaçant {command} :',
  'In Claude Code, {mcp} lists {server} as connected.': 'Dans Claude Code, {mcp} affiche {server} comme connecté.',
  'If {az} answers that consent is required (AADSTS65001), the gate application does not trust the Azure CLI yet: ask the gate administrators to pre-authorize it.':
    'Si {az} répond qu’un consentement est requis (AADSTS65001), l’application de la passerelle ne fait pas encore confiance à Azure CLI : demandez aux administrateurs de la passerelle de la préautoriser.',
  'Recommended for most people.': 'Recommandé pour la plupart des utilisateurs.',
  'Add the gate to Claude Desktop as an extension: no terminal, nothing else to install, you sign in with your usual account.':
    'Ajoutez la passerelle à Claude Desktop comme extension : pas de terminal, rien d’autre à installer, vous vous connectez avec votre compte habituel.',
  'Download the Claude Desktop extension': 'Télécharger l’extension Claude Desktop',
  'Download the extension with the button above.': 'Téléchargez l’extension avec le bouton ci-dessus.',
  'Double-click the downloaded file, or drag it into Claude Desktop under {settings}, {extensions}. Then click {install}.':
    'Ouvrez le fichier téléchargé d’un double clic, ou faites-le glisser dans Claude Desktop sous {settings}, {extensions}. Cliquez ensuite sur {install}.',
  Settings: 'Paramètres',
  Extensions: 'Extensions',
  Install: 'Installer',
  "Your browser then opens: sign in once. The gate's tools appear in Claude as soon as you are signed in, and Claude stays signed in after that.":
    'Votre navigateur s’ouvre alors : connectez-vous une fois. Les outils de la passerelle apparaissent dans Claude dès que vous êtes connecté, et Claude reste connecté ensuite.',
  "Start a {new}: a conversation opened before the sign-in does not pick up the gate's tools.":
    'Ouvrez une {new} : une conversation ouverte avant la connexion ne voit pas les outils de la passerelle.',
  'new conversation': 'nouvelle conversation',
  'If Claude Desktop refuses to install it, your organization may only allow approved extensions: ask your Claude administrators.':
    'Si Claude Desktop refuse de l’installer, votre organisation n’autorise peut-être que les extensions approuvées : demandez à vos administrateurs Claude.',
  'Advanced: {bridge} and other MCP clients': 'Avancé : {bridge} et autres clients MCP',
  'Claude Desktop and most other MCP clients only start local servers: {bridge} (Node.js, run with npx) bridges them to the gate.':
    'Claude Desktop et la plupart des autres clients MCP ne lancent que des serveurs locaux : {bridge} (Node.js, lancé avec npx) les relie à la passerelle.',
  'Get a token:': 'Obtenez un jeton :',
  'token command': 'commande de jeton',
  'Add the server to {file} (Settings, Developer, Edit config) and paste the token after {bearer}:':
    'Ajoutez le serveur à {file} (Paramètres, Développeur, Modifier la configuration) et collez le jeton après {bearer} :',
  'Restart the client.': 'Redémarrez le client.',
  'The token lasts about an hour. To refresh it, run the token command again, replace {header} and restart the client; the extension and Claude Code refresh it on their own. Clients that speak Streamable HTTP and accept custom headers can use the endpoint directly with an {auth} header.':
    'Le jeton dure environ une heure. Pour le renouveler, relancez la commande de jeton, remplacez {header} et redémarrez le client ; l’extension et Claude Code le renouvellent d’eux-mêmes. Les clients qui parlent Streamable HTTP et acceptent des en-têtes personnalisés peuvent utiliser le point de terminaison directement avec un en-tête {auth}.',
  'The {provider} provider talks to the gate, whatever the DNS provider behind a zone: the gate holds the provider credentials, Terraform only proves who runs it.':
    'Le fournisseur {provider} dialogue avec la passerelle, quel que soit le fournisseur DNS derrière une zone : la passerelle détient les identifiants du fournisseur, Terraform prouve seulement qui l’exécute.',
  'Terraform reads its token from {env}: get one with {button} above (valid up to one hour).':
    'Terraform lit son jeton dans {env} : obtenez-en un avec {button} ci-dessus (valable une heure au plus).',
  "Terraform signs in with a token of the gate's issuer (locally, your {login}: {command}); the provider documentation lists the supported sign-in methods.":
    'Terraform se connecte avec un jeton de l’émetteur de la passerelle (en local, votre {login} : {command}) ; la documentation du fournisseur liste les méthodes de connexion prises en charge.',
  "Terraform signs in with a token of the gate's issuer; the provider documentation lists the supported sign-in methods.":
    'Terraform se connecte avec un jeton de l’émetteur de la passerelle ; la documentation du fournisseur liste les méthodes de connexion prises en charge.',
  'To move records the gate already holds into a stack, open a zone and use Export Terraform.':
    'Pour reprendre dans une stack des enregistrements que la passerelle gère déjà, ouvrez une zone et utilisez Exporter en Terraform.',
  'The REST API under {path} is the same for every DNS provider and accepts bearer tokens. A change is planned first, then that exact plan is applied:':
    'L’API REST sous {path} est la même pour tous les fournisseurs DNS et accepte les jetons bearer. Une modification est d’abord planifiée, puis ce plan exact est appliqué :',
  'Also {put} and {delete} for one record set, and {audit} for the journal.':
    'Également {put} et {delete} pour un enregistrement, et {audit} pour le journal.',
  'A plan is valid for a few minutes, for the identity that made it, and only while the zone is unchanged.':
    'Un plan est valable quelques minutes, pour l’identité qui l’a créé, et seulement tant que la zone n’a pas changé.',
  'Technical details': 'Détails techniques',
  'Gate URL': 'URL de la passerelle',
  'gate URL': 'URL de la passerelle',
  'MCP endpoint': 'Point de terminaison MCP',
  'Sign-in': 'Connexion',
  'Entra ID tenant': 'Tenant Entra ID',
  'tenant id': 'identifiant du tenant',
  'issuer URL': 'URL de l’émetteur',
  Issuer: 'Émetteur',
  'Application (client) id': 'Identifiant d’application (client)',
  'client id': 'identifiant client',
  'Token scope': 'Portée du jeton',
  'token scope': 'portée du jeton',
  'Extension download': 'Téléchargement de l’extension',
  'extension URL': 'URL de l’extension',

  // lib/connect.ts placeholders inside snippets (no straight apostrophe: they land in shell quotes)
  '<command printing an access token>': '<commande qui affiche un jeton d’accès>',
  '<scope of the gate application>': '<portée de l’application de la passerelle>',
  '<paste the access token here>': '<collez le jeton d’accès ici>',
  '<paste the token from "Get an API token">': '<collez le jeton obtenu avec « Obtenir un jeton API »>',

  // TokenAction
  'API token': 'Jeton API',
  'A token for curl and Terraform, signed by the gate, valid up to one hour and never beyond your session. It acts as you: your permissions, nothing more.':
    'Un jeton pour curl et Terraform, signé par la passerelle, valable une heure au plus et jamais au-delà de votre session. Il agit en votre nom : vos droits, rien de plus.',
  'Get an API token': 'Obtenir un jeton API',
  'Getting a token…': 'Obtention du jeton…',
  'Tokens are issued to people signed in to this console only.': 'Les jetons ne sont délivrés qu’aux personnes connectées à cette console.',
  'This gate does not issue tokens.': 'Cette passerelle ne délivre pas de jetons.',
  Copy: 'Copier',
  Copied: 'Copié',
  Expires: 'Expire',
  'Shown once: copy it now, the gate does not keep it. Treat it like a password.':
    'Affiché une seule fois : copiez-le maintenant, la passerelle ne le conserve pas. Traitez-le comme un mot de passe.',
  'Terraform (the provider reads': 'Terraform (le fournisseur lit',
  'Hide the token': 'Masquer le jeton',
  'Get a new one': 'En obtenir un nouveau',

  // HclBlock
  Download: 'Télécharger',

  // TerraformPanel
  'Export Terraform': 'Exporter en Terraform',
  'Record sets managed by the gate, as': 'Les enregistrements gérés par la passerelle, sous forme de ressources',
  'resources with import blocks. Paste into your stack, the first plan should be empty.':
    'avec des blocs import. Collez-les dans votre stack : le premier plan doit être vide.',
  Team: 'Équipe',
  'All teams': 'Toutes les équipes',

  // ConnectedApps
  'Applications you allowed to act for you on this gate, with your permissions limited to what you accepted. Revoke one to cut its access.':
    'Les applications que vous avez autorisées à agir pour vous sur cette passerelle, avec vos droits limités à ce que vous avez accepté. Révoquez-en une pour couper son accès.',
  Administration: 'Administration',
  'Filter by': 'Filtrer par',
  'Client id': 'Identifiant client',
  'User (issuer:id)': 'Utilisateur (émetteur:id)',
  Show: 'Afficher',
  'Revoke all': 'Tout révoquer',
  Mine: 'Les miennes',
  'Revoke the access of {app} for {user}? It stops working within a minute.':
    'Révoquer l’accès de {app} pour {user} ? Il cesse de fonctionner en moins d’une minute.',
  'Revoke the access of {app}? It stops working within a minute.': 'Révoquer l’accès de {app} ? Il cesse de fonctionner en moins d’une minute.',
  '{app} no longer has access.': '{app} n’a plus accès.',
  'Revoke every grant of the client {value}?': 'Révoquer toutes les autorisations du client {value} ?',
  'Revoke every grant of the subject {value}?': 'Révoquer toutes les autorisations de l’utilisateur {value} ?',
  '{n} grant revoked.': '{n} autorisation révoquée.',
  '{n} grants revoked.': '{n} autorisations révoquées.',
  'Connected applications could not be loaded': 'Impossible de charger les applications connectées',
  'No connected application': 'Aucune application connectée',
  'No grant matches.': 'Aucune autorisation ne correspond.',
  'You have not allowed any application yet.': 'Vous n’avez encore autorisé aucune application.',
  Used: 'Utilisé',
  ', expires': ', expire',
  Revoked: 'Révoqué',
  Expired: 'Expiré',
  Revoke: 'Révoquer',
};
