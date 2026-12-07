# TP — Mise en œuvre Active Directory (esup.local)

Scripts PowerShell du projet ESUP : annuaire Active Directory multi-sites (Paris, Lyon, Nantes) sous Windows Server 2022.
Les prompts IA qui ont servi à produire les scripts sont documentés en annexe : [Docs/Prompts-IA.md](Docs/Prompts-IA.md).

## Environnement

| Machine | Rôle | IP |
|---|---|---|
| BOGOSS | DC1 : AD DS, DNS, DHCP, catalogue global, serveur de fichiers | 192.168.10.10 |
| DC02 | DC supplémentaire : AD DS, DNS, catalogue global | 192.168.10.11 |
| PCPARIS01 | Poste client Windows 11 | DHCP (192.168.10.54) |

Domaine `esup.local` (NetBIOS `ESUP`), niveau fonctionnel Windows Server 2016, réseau 192.168.10.0/24.

## Scripts

| Script | Niveau | Rôle |
|---|---|---|
| [01_Promotion-DC-esup.local.ps1](Scripts/01_Promotion-DC-esup.local.ps1) | N1 | Création de la forêt `esup.local` (`Install-ADDSForest`, script généré par l'assistant de promotion) |
| [02_Creation-OU-Sites.ps1](Scripts/02_Creation-OU-Sites.ps1) | N1 | Création idempotente de l'arborescence d'OU d'un ou plusieurs sites |
| [03_Import-Utilisateurs-CSV.ps1](Scripts/03_Import-Utilisateurs-CSV.ps1) | N2 | Import massif CSV : contrôles par ligne, mots de passe aléatoires (RNG) avec empreinte SHA-256, `-WhatIf`, journal et rapport |
| [04_Creation-Partages.ps1](Scripts/04_Creation-Partages.ps1) | N2 | Partages `Perso$`, `Pedagogie`, `Logiciels$`, droits NTFS en modèle AGDLP, ABE, dossiers personnels |
| [05_Validation-GPO-WMI.ps1](Scripts/05_Validation-GPO-WMI.ps1) | N2 | Validation du ciblage des GPO par boucle WMI (ProductType, RSOP_GPO, logiciel déployé) |
| [06_Promotion-DC02-supplementaire.ps1](Scripts/06_Promotion-DC02-supplementaire.ps1) | N3 | Promotion du second contrôleur de domaine (`Install-ADDSDomainController`) |
| [07_Simulation-BruteForce.ps1](Scripts/07_Simulation-BruteForce.ps1) | N3 | **Laboratoire uniquement** : génère des échecs d'authentification (force brute, pulvérisation, énumération) |
| [08_Audit-BruteForce.ps1](Scripts/08_Audit-BruteForce.ps1) | N3 | Analyse des journaux Sécurité de tous les DC (4625, 4768, 4771, 4776, 4740) et rapport d'audit HTML/CSV |

Données de test : [Docs/N1_Comptes-utilisateurs.csv](Docs/N1_Comptes-utilisateurs.csv) (15 comptes créés à la main) et
[Docs/N2_Import-utilisateurs.csv](Docs/N2_Import-utilisateurs.csv) (90 comptes valides + 5 lignes volontairement erronées).

## Utilisation

Prérequis : Windows PowerShell 5.1, module ActiveDirectory (RSAT), exécution en administrateur du domaine sur un DC.

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force

# N1 - OU des sites LYON et NANTES
.\02_Creation-OU-Sites.ps1 -Sites LYON, NANTES

# N2 - import CSV : simulation puis exécution réelle
.\03_Import-Utilisateurs-CSV.ps1 -CsvPath .\N2_Import-utilisateurs.csv -WhatIf
.\03_Import-Utilisateurs-CSV.ps1 -CsvPath .\N2_Import-utilisateurs.csv

# N2 - partages, puis validation du ciblage GPO
.\04_Creation-Partages.ps1
.\05_Validation-GPO-WMI.ps1

# N3 - audit des attaques par mot de passe (rapport dans C:\Scripts\Rapports)
.\08_Audit-BruteForce.ps1 -Heures 24
```

Chaque script contient une aide détaillée : `Get-Help .\03_Import-Utilisateurs-CSV.ps1 -Full`.

## Documentation

- [Docs/Dossier-Architecture-Technique_esup.local.pdf](Docs/Dossier-Architecture-Technique_esup.local.pdf) : schéma des OU, matrice des droits, inventaire des GPO
- [Docs/Cahier-de-Recette-GPResult_esup.local.pdf](Docs/Cahier-de-Recette-GPResult_esup.local.pdf) : tests, captures et audit GPResult
- [Docs/Prompts-IA.md](Docs/Prompts-IA.md) : annexe des prompts IA

## Sécurité

- Aucun mot de passe réel n'est stocké dans ce dépôt ; les scripts ne journalisent que des empreintes SHA-256.
- `07_Simulation-BruteForce.ps1` ne doit être exécuté que sur l'infrastructure de TP, contre le compte de test dédié.
