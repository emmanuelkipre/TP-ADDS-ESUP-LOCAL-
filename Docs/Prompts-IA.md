# Annexe – Prompts IA utilisés

Le sujet (Niveau 2 et livrable « Dépôt GitHub / Scripts PowerShell ») demande de documenter les prompts IA ayant servi à produire les scripts.
Assistant utilisé : **Claude (Anthropic)**, via Claude Code.

---

## Script 02 – Création des OU par site (`Scripts/02_Creation-OU-Sites.ps1`)

**Prompt :**
> Écris un script PowerShell qui crée, sous `OU=ESUP,DC=esup,DC=local`, l'arborescence d'un ou plusieurs sites (LYON, NANTES) : `Utilisateurs` (Etudiants, Intervenants, Administration, IT), `Ordinateurs` (Postes, Salles-Examens) et `Groupes`. Le script doit être réutilisable : il ne doit pas planter si une OU existe déjà, il doit protéger les OU contre la suppression accidentelle et afficher l'arborescence obtenue.

**Points retenus / vérifiés :**
- Idempotence : test d'existence avant `New-ADOrganizationalUnit`.
- `-ProtectedFromAccidentalDeletion $true`.
- Correction faite : noms des sites en majuscules pour être cohérents avec l'OU `PARIS` créée à la main.

---

## Script 03 – Import massif CSV (`Scripts/03_Import-Utilisateurs-CSV.ps1`)

**Prompt :**
> Génère un script PowerShell robuste et commenté pour importer en masse des utilisateurs dans le domaine `esup.local` à partir d'un CSV (`Prenom;Nom;Site;Profil;Fonction`).
> Exigences :
> - login `prenom.nom` en minuscules, sans accents ni espaces, limité à 20 caractères ;
> - compte créé dans `OU=<Profil>,OU=Utilisateurs,OU=<Site>,OU=ESUP` et ajouté à un groupe global `GG_<Site>_<Profil>` (créé s'il n'existe pas dans `OU=Groupes` du site) ;
> - mot de passe aléatoire de 16 caractères généré de façon cryptographique, conforme à la Default Domain Policy (12 caractères + complexité), changement obligatoire à la première connexion ;
> - ne jamais écrire de mot de passe en clair dans les journaux : stocker seulement son empreinte SHA-256 ; export en clair uniquement sur option, dans un fichier aux droits NTFS restreints aux Administrateurs ;
> - gestion des erreurs ligne par ligne (try/catch) : données manquantes, site/profil inconnu, doublon dans le CSV, compte déjà existant, OU absente ; une erreur ne doit pas arrêter l'import ;
> - mode simulation `-WhatIf`, journal `Start-Transcript`, rapport CSV et bilan final ;
> - compatible Windows PowerShell 5.1.

**Points retenus / vérifiés :**
- Génération du mot de passe avec `RandomNumberGenerator` (et non `Get-Random`, non cryptographique), au moins un caractère de chaque classe, puis mélange.
- Hash SHA-256 = traçabilité sans stockage du secret (on peut vérifier qu'un mot de passe remis correspond à l'empreinte du rapport).
- Correction faite : les écritures de journal/rapport forcées avec `-WhatIf:$false` pour que la simulation produise quand même son rapport.
- Fichier CSV de test (`Docs/N2_Import-utilisateurs.csv`) : 90 comptes valides + 5 lignes volontairement fausses (compte existant, doublon, site inconnu, prénom manquant, profil inconnu) pour démontrer la gestion des erreurs.
- Résultat sur le DC : 90 comptes créés, 2 ignorés, 3 erreurs (conforme à la simulation).
- Tests effectués : fonctions de normalisation du login (`Élise Gérard` → `elise.gerard`) et de génération de mot de passe (16 caractères, 4 classes) validées avant exécution sur le DC.

---

## Script 04 – Partages et dossiers personnels (`Scripts/04_Creation-Partages.ps1`)

**Prompt :**
> Écris un script PowerShell idempotent qui prépare sur le serveur BOGOSS les partages nécessaires aux GPO métier ESUP :
> - `Perso$` (caché) avec un dossier par utilisateur de l'OU ESUP, accessible uniquement par son propriétaire (Modification) et les administrateurs, pour le lecteur H: ;
> - `Pedagogie` pour le lecteur P:, avec des droits suivant le modèle AGDLP : groupes domaine local `DL_Pedagogie_Lecture` (Etudiants, Administration) et `DL_Pedagogie_Modif` (Intervenants, IT) contenant les groupes globaux `GG_<SITE>_<Profil>` ;
> - `Logiciels$` (caché) lisible par les comptes ordinateurs, pour déployer des .msi par GPO.
> Droits de partage larges, sécurité portée par le NTFS, énumération basée sur l'accès (ABE) activée. Les comptes intégrés doivent être résolus par SID pour fonctionner sur un Windows en français.

**Points retenus / vérifiés :**
- Résolution des comptes intégrés par SID (`S-1-5-32-544`, `S-1-5-18`, `S-1-5-11`) : évite les erreurs « Administrators » / « Administrateurs ».
- Racine `Perso` : Utilisateurs authentifiés en lecture **sur ce dossier seulement** (pas d'héritage) → chacun ne voit/ouvre que son propre dossier (ABE).

---

## Script 05 – Validation du ciblage GPO par boucle WMI (`Scripts/05_Validation-GPO-WMI.ps1`)

**Prompt :**
> Écris un script PowerShell qui boucle sur tous les ordinateurs de l'OU ESUP (et les contrôleurs de domaine comme témoins) et, via WMI à distance (CIM sur DCOM), récupère : le système et son ProductType (critère du filtre WMI `ProductType = 1`), les GPO réellement appliquées lues dans l'espace RSoP `root\rsop\computer` (classe `RSOP_GPO`, en tenant compte de `filterAllowed` et `accessDenied`), et la présence du logiciel déployé (7-Zip). Il doit conclure CONFORME / NON CONFORME / INJOIGNABLE par machine, gérer les erreurs (machine éteinte, pare-feu) sans s'arrêter, et exporter un rapport CSV.

**Points retenus / vérifiés :**
- Le ping n'est qu'informatif (bloqué par défaut sur les postes Windows) : la connexion WMI est tentée quand même.
- `Win32_InstalledWin32Program` utilisé à la place de `Win32_Product` (qui est lent et déclenche une vérification/réparation des MSI).
- Les DC servent de témoins négatifs : ProductType 2, ils ne doivent pas recevoir GPO-Deploiements-Logiciels.
- Prérequis ajouté : règle de pare-feu « Infrastructure de gestion Windows (WMI) » ouverte sur les postes par GPO.

---

## Script 07 – Simulation d'attaques par mot de passe (`Scripts/07_Simulation-BruteForce.ps1`)

**Prompt :**
> Pour valider mon script d'audit dans mon laboratoire de TP (domaine esup.local), écris un script PowerShell qui génère des échecs d'authentification réalistes contre mes contrôleurs de domaine : une force brute de 8 essais sur un compte de test dédié (pour déclencher le verrouillage à 5 essais), une pulvérisation d'un mot de passe probable sur 10 comptes étudiants (1 essai chacun, sous le seuil), et des tentatives sur des comptes inexistants. Utilise des mots de passe faux générés aléatoirement et ValidateCredentials.

**Points retenus / vérifiés :**
- Usage strictement limité au laboratoire ; compte cible dédié `test.bruteforce` pour ne pas verrouiller de vrais utilisateurs.
- La pulvérisation reste sous le seuil de verrouillage (c'est ce qui la rend difficile à voir sans corrélation par source).

---

## Script 08 – Audit automatisé des attaques par force brute (`Scripts/08_Audit-BruteForce.ps1`)

**Prompt :**
> Écris un script PowerShell d'audit de sécurité pour l'AD esup.local. Il doit collecter sur tous les contrôleurs de domaine (Invoke-Command) les événements du journal Sécurité 4625, 4768, 4771, 4776 et 4740 sur une période paramétrable, extraire du XML de chaque événement le compte, la source (IP ou poste) et le code d'erreur, puis détecter : la force brute (≥ 5 échecs sur un compte en 10 minutes, fenêtre glissante), la pulvérisation de mots de passe (une source qui échoue sur ≥ 5 comptes), l'énumération (comptes inexistants), les échecs sur des comptes privilégiés et les verrouillages. Chaque alerte reçoit une criticité. Produis un rapport HTML lisible (synthèse, alertes, comptes et sources les plus visés, recommandations) et un export CSV horodatés. Compatible PowerShell 5.1, commenté.

**Points retenus / vérifiés :**
- 4768 ajouté : un compte inexistant produit un échec de demande de TGT (0x6) et non un 4771.
- Les événements de succès (statut 0x0) et les comptes machines (`…$`) sont exclus avant l'analyse.
- Prérequis : stratégie d'audit avancée sur la Default Domain Controllers Policy (validation des informations d'identification, service d'authentification Kerberos, ouverture de session, gestion des comptes d'utilisateur), sinon les échecs ne sont pas journalisés.
