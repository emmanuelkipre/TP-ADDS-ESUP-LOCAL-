<#
.SYNOPSIS
    Crée l'arborescence d'OU d'un ou plusieurs sites ESUP dans le domaine esup.local.

.DESCRIPTION
    Pour chaque site, crée sous OU=ESUP,DC=esup,DC=local :
        <Site>
        ├── Utilisateurs
        │   ├── Etudiants
        │   ├── Intervenants
        │   ├── Administration
        │   └── IT
        ├── Ordinateurs
        │   ├── Postes
        │   └── Salles-Examens
        └── Groupes
    Le script est idempotent : une OU qui existe déjà est ignorée (pas d'erreur).
    Toutes les OU sont protégées contre la suppression accidentelle.

.PARAMETER Sites
    Liste des sites à créer. Par défaut : LYON, NANTES (PARIS est créé à la main pour la démonstration N1).
    Les noms de site sont en majuscules, comme l'OU PARIS.

.EXAMPLE
    .\02_Creation-OU-Sites.ps1
    .\02_Creation-OU-Sites.ps1 -Sites PARIS,LYON,NANTES
#>
param(
    [string[]]$Sites = @("LYON", "NANTES")
)

Import-Module ActiveDirectory -ErrorAction Stop

$DomainDN = (Get-ADDomain).DistinguishedName      # DC=esup,DC=local
$RootDN   = "OU=ESUP,$DomainDN"

# Structure type d'un site : chemin relatif (parent) -> sous-OU à créer
$Structure = [ordered]@{
    ""              = @("Utilisateurs", "Ordinateurs", "Groupes")
    "Utilisateurs"  = @("Etudiants", "Intervenants", "Administration", "IT")
    "Ordinateurs"   = @("Postes", "Salles-Examens")
}

function New-OUIfMissing {
    param([string]$Name, [string]$Path)
    $dn = "OU=$Name,$Path"
    if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'" -ErrorAction SilentlyContinue) {
        Write-Host "[=] Existe déjà : $dn" -ForegroundColor Yellow
        return
    }
    try {
        New-ADOrganizationalUnit -Name $Name -Path $Path -ProtectedFromAccidentalDeletion $true -ErrorAction Stop
        Write-Host "[+] Créée      : $dn" -ForegroundColor Green
    }
    catch {
        Write-Host "[!] Erreur     : $dn -> $($_.Exception.Message)" -ForegroundColor Red
    }
}

# L'OU racine ESUP doit exister
New-OUIfMissing -Name "ESUP" -Path $DomainDN

foreach ($Site in $Sites) {
    Write-Host "`n=== Site : $Site ===" -ForegroundColor Cyan
    $SiteDN = "OU=$Site,$RootDN"
    New-OUIfMissing -Name $Site -Path $RootDN

    foreach ($Parent in $Structure.Keys) {
        $ParentDN = if ($Parent) { "OU=$Parent,$SiteDN" } else { $SiteDN }
        foreach ($Child in $Structure[$Parent]) {
            New-OUIfMissing -Name $Child -Path $ParentDN
        }
    }
}

Write-Host "`nArborescence obtenue :" -ForegroundColor Cyan
Get-ADOrganizationalUnit -SearchBase $RootDN -Filter * |
    Sort-Object DistinguishedName |
    Select-Object Name, DistinguishedName |
    Format-Table -AutoSize
