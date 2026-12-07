<#
.SYNOPSIS
    Simulation d'attaques par mot de passe contre le domaine du LABORATOIRE esup.local (TP AD DS - Niveau 3).

.DESCRIPTION
    ⚠ Usage pédagogique uniquement, sur l'infrastructure de TP. Sert à générer des événements de sécurité
    réalistes sur les contrôleurs de domaine, pour valider le script d'audit 08_Audit-BruteForce.ps1.

    3 scénarios, chacun avec de faux mots de passe générés aléatoirement :
      1. Force brute   : N tentatives sur UN compte (test.bruteforce) -> dépasse le seuil de 5 -> verrouillage (4740)
      2. Pulvérisation : 1 tentative sur PLUSIEURS comptes étudiants (sous le seuil, pas de verrouillage)
      3. Énumération   : tentatives sur des comptes inexistants (admin, root, test...)

    Les authentifications passent par une liaison LDAP authentifiée (ValidateCredentials), ce qui produit
    sur le DC les événements 4771 (Kerberos) et/ou 4776 (NTLM), et 4740 pour le verrouillage.

.PARAMETER CompteCible
    Compte visé par la force brute. Par défaut : test.bruteforce (compte de test dédié).

.PARAMETER Tentatives
    Nombre d'essais de force brute (par défaut 8, supérieur au seuil de verrouillage de 5).

.EXAMPLE
    .\07_Simulation-BruteForce.ps1
#>
[CmdletBinding()]
param(
    [string]$Domaine = "esup.local",
    [string]$CompteCible = "test.bruteforce",
    [int]$Tentatives = 8,
    [string[]]$ComptesPulverisation = @("emma.bernard", "hugo.dubois", "lea.thomas", "anais.muller", "enzo.fontaine",
                                         "juliette.joly", "maxime.marchand", "sofia.pierre", "arthur.morin", "elise.gerard"),
    [string[]]$ComptesInexistants = @("admin", "root", "test", "administrator", "support")
)

Add-Type -AssemblyName System.DirectoryServices.AccountManagement
$contexte = New-Object System.DirectoryServices.AccountManagement.PrincipalContext(
    [System.DirectoryServices.AccountManagement.ContextType]::Domain, $Domaine)

function New-FauxMotDePasse { -join ((65..90) + (97..122) + (48..57) | Get-Random -Count 12 | ForEach-Object { [char]$_ }) }

function Test-Authentification([string]$Login, [string]$MotDePasse) {
    try { return $contexte.ValidateCredentials($Login, $MotDePasse) }
    catch { return $false }
}

Write-Host "`n=== SIMULATION D'ATTAQUES (LABORATOIRE $Domaine) ===" -ForegroundColor Cyan
Write-Host "Poste source : $env:COMPUTERNAME   Début : $(Get-Date -Format 'HH:mm:ss')`n"

Write-Host "[1] Force brute : $Tentatives essais sur '$CompteCible'" -ForegroundColor Yellow
for ($i = 1; $i -le $Tentatives; $i++) {
    $ok = Test-Authentification $CompteCible (New-FauxMotDePasse)
    Write-Host ("    essai {0,2} -> {1}" -f $i, $(if ($ok) { "SUCCÈS" } else { "échec" }))
    Start-Sleep -Milliseconds 400
}

Write-Host "`n[2] Pulvérisation de mot de passe : 1 essai sur $($ComptesPulverisation.Count) comptes" -ForegroundColor Yellow
$motCommun = "Printemps2026!"   # mot de passe « probable » testé sur tous les comptes
foreach ($c in $ComptesPulverisation) {
    $ok = Test-Authentification $c $motCommun
    Write-Host ("    {0,-18} -> {1}" -f $c, $(if ($ok) { "SUCCÈS" } else { "échec" }))
    Start-Sleep -Milliseconds 300
}

Write-Host "`n[3] Énumération de comptes : $($ComptesInexistants.Count) comptes inexistants" -ForegroundColor Yellow
foreach ($c in $ComptesInexistants) {
    $null = Test-Authentification $c (New-FauxMotDePasse)
    Write-Host ("    {0,-18} -> échec" -f $c)
    Start-Sleep -Milliseconds 300
}

$contexte.Dispose()
Write-Host "`nFin de la simulation : $(Get-Date -Format 'HH:mm:ss'). Lancer maintenant 08_Audit-BruteForce.ps1 sur un DC." -ForegroundColor Cyan
