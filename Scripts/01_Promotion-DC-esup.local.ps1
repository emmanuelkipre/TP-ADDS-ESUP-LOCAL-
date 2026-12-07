#
# Script Windows PowerShell pour le déploiement d'AD DS
# Généré par l'assistant "Configuration des services de domaine Active Directory"
# (bouton "Afficher le script") lors de la promotion de BOGOSS en premier DC de esup.local
#
# Crée une nouvelle forêt esup.local (NetBIOS ESUP), niveau fonctionnel Windows Server 2016 (WinThreshold),
# installe le DNS, chemins par défaut. Le mot de passe DSRM est demandé à l'exécution.
#

Import-Module ADDSDeployment
Install-ADDSForest `
-CreateDnsDelegation:$false `
-DatabasePath "C:\Windows\NTDS" `
-DomainMode "WinThreshold" `
-DomainName "esup.local" `
-DomainNetbiosName "ESUP" `
-ForestMode "WinThreshold" `
-InstallDns:$true `
-LogPath "C:\Windows\NTDS" `
-NoRebootOnCompletion:$false `
-SysvolPath "C:\Windows\SYSVOL" `
-Force:$true
