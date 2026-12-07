#
# Script Windows PowerShell pour le déploiement d'AD DS
# Généré par l'assistant "Configuration des services de domaine Active Directory" (bouton "Afficher le script")
# lors de la promotion de DC02 en contrôleur de domaine SUPPLÉMENTAIRE du domaine esup.local (TP AD DS - Niveau 3).
#
# Ajoute DC02 au domaine existant esup.local, avec DNS et catalogue global, site Default-First-Site-Name,
# réplication initiale depuis BOGOSS.esup.local. Le mot de passe DSRM est demandé à l'exécution.
# Prérequis : DC02 membre du domaine, DNS pointant vers BOGOSS, rôle AD-Domain-Services installé.
#

Import-Module ADDSDeployment
Install-ADDSDomainController `
-NoGlobalCatalog:$false `
-CreateDnsDelegation:$false `
-CriticalReplicationOnly:$false `
-DatabasePath "C:\Windows\NTDS" `
-DomainName "esup.local" `
-InstallDns:$true `
-LogPath "C:\Windows\NTDS" `
-NoRebootOnCompletion:$false `
-ReplicationSourceDC "BOGOSS.esup.local" `
-SiteName "Default-First-Site-Name" `
-SysvolPath "C:\Windows\SYSVOL" `
-Force:$true