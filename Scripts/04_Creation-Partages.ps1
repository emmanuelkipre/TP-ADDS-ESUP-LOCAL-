<#
.SYNOPSIS
    Prépare les partages réseau ESUP sur le serveur de fichiers (BOGOSS) pour les GPO métier (TP AD DS - Niveau 2).

.DESCRIPTION
    Crée sous C:\Partages :
      - Perso       -> partage caché "Perso$"     : dossiers personnels (lecteur H:), 1 sous-dossier par utilisateur
      - Pedagogie   -> partage      "Pedagogie"   : partage pédagogique (lecteur P:)
      - Logiciels   -> partage caché "Logiciels$" : paquets .msi pour l'installation par GPO

    Modèle de droits AGDLP pour le partage pédagogique :
      comptes -> groupes globaux GG_<SITE>_<Profil> -> groupes domaine local DL_Pedagogie_* -> droits NTFS
        DL_Pedagogie_Lecture : GG_*_Etudiants, GG_*_Administration   -> Lecture et exécution
        DL_Pedagogie_Modif   : GG_*_Intervenants, GG_*_IT             -> Modification

    Dossiers personnels : seul l'utilisateur (Modification) et les administrateurs/SYSTEM (Contrôle total)
    y ont accès. L'énumération basée sur l'accès (ABE) masque les dossiers des autres utilisateurs.

    Le script est idempotent : il peut être relancé (nouveaux utilisateurs) sans erreur.

.EXAMPLE
    .\04_Creation-Partages.ps1

.NOTES
    TP AD DS - ESUP. Script généré avec l'assistance d'une IA (voir Docs/Prompts-IA.md).
    À exécuter en administrateur du domaine sur le serveur de fichiers (ici le DC BOGOSS).
#>
[CmdletBinding()]
param(
    [string]$Racine = "C:\Partages"
)

Import-Module ActiveDirectory -ErrorAction Stop

$DomainDN    = (Get-ADDomain).DistinguishedName
$NetBIOS     = (Get-ADDomain).NetBIOSName
$Sites       = @("PARIS", "LYON", "NANTES")

# Noms de comptes résolus à partir de leur SID (indépendant de la langue de Windows)
function Get-NomDepuisSid([string]$Sid) {
    return (New-Object Security.Principal.SecurityIdentifier $Sid).Translate([Security.Principal.NTAccount]).Value
}
$Admins     = Get-NomDepuisSid "S-1-5-32-544"   # BUILTIN\Administrateurs
$Systeme    = Get-NomDepuisSid "S-1-5-18"       # AUTORITE NT\Système
$Authentif  = Get-NomDepuisSid "S-1-5-11"       # AUTORITE NT\Utilisateurs authentifiés

function Write-Etape([string]$Message) { Write-Host "`n=== $Message ===" -ForegroundColor Cyan }
function Write-Ok([string]$Message)    { Write-Host "[+] $Message" -ForegroundColor Green }
function Write-Info([string]$Message)  { Write-Host "[=] $Message" -ForegroundColor Yellow }

# Crée une règle d'accès NTFS. $Heritage : "Tout" (dossier, sous-dossiers, fichiers) ou "DossierSeul"
function New-Regle([string]$Compte, [string]$Droits, [string]$Heritage = "Tout") {
    $inh = if ($Heritage -eq "Tout") { "ContainerInherit, ObjectInherit" } else { "None" }
    return New-Object Security.AccessControl.FileSystemAccessRule($Compte, $Droits, $inh, "None", "Allow")
}

# Applique un jeu de règles sur un dossier. $Proteger = $true coupe l'héritage (droits explicites uniquement)
function Set-DroitsDossier([string]$Chemin, [array]$Regles, [bool]$Proteger = $true) {
    $acl = Get-Acl $Chemin
    if ($Proteger) {
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($r in @($acl.Access)) { [void]$acl.RemoveAccessRule($r) }
    }
    foreach ($r in $Regles) { $acl.AddAccessRule($r) }
    Set-Acl -Path $Chemin -AclObject $acl
}

function New-DossierSiAbsent([string]$Chemin) {
    if (-not (Test-Path $Chemin)) { New-Item -ItemType Directory -Path $Chemin -Force | Out-Null; Write-Ok "Dossier créé : $Chemin" }
    else { Write-Info "Dossier existant : $Chemin" }
}

function New-PartageSiAbsent([string]$Nom, [string]$Chemin, [string]$Description) {
    if (Get-SmbShare -Name $Nom -ErrorAction SilentlyContinue) { Write-Info "Partage existant : \\$env:COMPUTERNAME\$Nom"; return }
    # Droits de PARTAGE larges (Utilisateurs authentifiés : Modifier, Admins : Contrôle total) :
    # la sécurité réelle est portée par les droits NTFS.
    New-SmbShare -Name $Nom -Path $Chemin -Description $Description `
        -FullAccess $Admins -ChangeAccess $Authentif `
        -FolderEnumerationMode AccessBased -ErrorAction Stop | Out-Null
    Write-Ok "Partage créé : \\$env:COMPUTERNAME\$Nom -> $Chemin (ABE activé)"
}

try {
    # ---------------------------------------------------------------------------------
    Write-Etape "1. Groupes domaine local (modèle AGDLP)"
    # ---------------------------------------------------------------------------------
    $ouRessources = "OU=Groupes-Ressources,OU=ESUP,$DomainDN"
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$ouRessources'" -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name "Groupes-Ressources" -Path "OU=ESUP,$DomainDN" -ProtectedFromAccidentalDeletion $true
        Write-Ok "OU créée : $ouRessources"
    }
    $groupesDL = [ordered]@{
        "DL_Pedagogie_Lecture" = @{ Desc = "Lecture sur le partage Pedagogie (P:)";      Profils = @("Etudiants", "Administration") }
        "DL_Pedagogie_Modif"   = @{ Desc = "Modification sur le partage Pedagogie (P:)"; Profils = @("Intervenants", "IT") }
    }
    foreach ($dl in $groupesDL.Keys) {
        if (-not (Get-ADGroup -Filter "Name -eq '$dl'" -ErrorAction SilentlyContinue)) {
            New-ADGroup -Name $dl -SamAccountName $dl -GroupScope DomainLocal -GroupCategory Security `
                -Path $ouRessources -Description $groupesDL[$dl].Desc
            Write-Ok "Groupe domaine local créé : $dl"
        } else { Write-Info "Groupe existant : $dl" }
        $membres = foreach ($s in $Sites) { foreach ($p in $groupesDL[$dl].Profils) { "GG_${s}_$p" } }
        Add-ADGroupMember -Identity $dl -Members $membres -ErrorAction Stop
        Write-Ok "$dl <- $($membres -join ', ')"
    }

    # ---------------------------------------------------------------------------------
    Write-Etape "2. Arborescence C:\Partages"
    # ---------------------------------------------------------------------------------
    $cheminPerso = Join-Path $Racine "Perso"
    $cheminPeda  = Join-Path $Racine "Pedagogie"
    $cheminLog   = Join-Path $Racine "Logiciels"
    foreach ($c in $Racine, $cheminPerso, $cheminPeda, $cheminLog) { New-DossierSiAbsent $c }
    foreach ($sous in "Cours", "Devoirs-a-rendre", "Ressources") { New-DossierSiAbsent (Join-Path $cheminPeda $sous) }

    # ---------------------------------------------------------------------------------
    Write-Etape "3. Droits NTFS"
    # ---------------------------------------------------------------------------------
    # Perso : les utilisateurs peuvent seulement traverser/lister la racine (pas ses sous-dossiers)
    Set-DroitsDossier $cheminPerso @(
        (New-Regle $Admins "FullControl"),
        (New-Regle $Systeme "FullControl"),
        (New-Regle $Authentif "ReadAndExecute" "DossierSeul")
    )
    Write-Ok "NTFS Perso : Admins/Système = Contrôle total, Utilisateurs authentifiés = Lecture (dossier racine seul)"

    Set-DroitsDossier $cheminPeda @(
        (New-Regle $Admins "FullControl"),
        (New-Regle $Systeme "FullControl"),
        (New-Regle "$NetBIOS\DL_Pedagogie_Lecture" "ReadAndExecute"),
        (New-Regle "$NetBIOS\DL_Pedagogie_Modif" "Modify")
    )
    Write-Ok "NTFS Pedagogie : DL_Pedagogie_Lecture = Lecture, DL_Pedagogie_Modif = Modification"

    # Logiciels : les COMPTES ORDINATEURS doivent pouvoir lire les .msi (installation au démarrage)
    Set-DroitsDossier $cheminLog @(
        (New-Regle $Admins "FullControl"),
        (New-Regle $Systeme "FullControl"),
        (New-Regle $Authentif "ReadAndExecute")
    )
    Write-Ok "NTFS Logiciels : Utilisateurs authentifiés (inclut les ordinateurs du domaine) = Lecture"

    # ---------------------------------------------------------------------------------
    Write-Etape "4. Partages SMB"
    # ---------------------------------------------------------------------------------
    New-PartageSiAbsent "Perso$"     $cheminPerso "Dossiers personnels ESUP (lecteur H:)"
    New-PartageSiAbsent "Pedagogie"  $cheminPeda  "Partage pedagogique ESUP (lecteur P:)"
    New-PartageSiAbsent "Logiciels$" $cheminLog   "Paquets MSI deployes par GPO"

    # ---------------------------------------------------------------------------------
    Write-Etape "5. Dossiers personnels (un par utilisateur sous OU=ESUP)"
    # ---------------------------------------------------------------------------------
    $nbCrees = 0; $nbExistants = 0
    $utilisateurs = Get-ADUser -SearchBase "OU=ESUP,$DomainDN" -Filter *
    foreach ($u in $utilisateurs) {
        $dossier = Join-Path $cheminPerso $u.SamAccountName
        try {
            if (-not (Test-Path $dossier)) {
                New-Item -ItemType Directory -Path $dossier -Force | Out-Null
                # Héritage conservé (Admins + Système depuis Perso) + droit Modification pour l'utilisateur
                Set-DroitsDossier $dossier @( (New-Regle "$NetBIOS\$($u.SamAccountName)" "Modify") ) $false
                $nbCrees++
            } else { $nbExistants++ }
        } catch {
            Write-Host "[!] $($u.SamAccountName) : $($_.Exception.Message)" -ForegroundColor Red
        }
    }
    Write-Ok "Dossiers personnels : $nbCrees créés, $nbExistants déjà existants (total utilisateurs : $($utilisateurs.Count))"

    # ---------------------------------------------------------------------------------
    Write-Etape "Bilan"
    # ---------------------------------------------------------------------------------
    Get-SmbShare -Name "Perso$", "Pedagogie", "Logiciels$" |
        Select-Object Name, Path, FolderEnumerationMode, Description | Format-Table -AutoSize
}
catch {
    Write-Host "ERREUR BLOQUANTE : $($_.Exception.Message)" -ForegroundColor Red
}
