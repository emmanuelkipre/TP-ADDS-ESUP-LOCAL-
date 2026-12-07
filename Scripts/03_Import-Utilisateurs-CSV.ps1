<#
.SYNOPSIS
    Import massif d'utilisateurs dans esup.local à partir d'un fichier CSV (TP AD DS - Niveau 2).

.DESCRIPTION
    Pour chaque ligne du CSV (Prenom;Nom;Site;Profil;Fonction), le script :
      1. valide les données (champs obligatoires, site et profil connus) ;
      2. construit le login prenom.nom (minuscules, sans accents ni espaces, 20 caractères max) ;
      3. ignore les doublons (déjà présents dans l'AD ou en double dans le CSV) ;
      4. vérifie que l'OU cible existe : OU=<Profil>,OU=Utilisateurs,OU=<Site>,OU=ESUP,DC=esup,DC=local ;
      5. génère un mot de passe aléatoire robuste (16 caractères, 4 classes de caractères,
         générateur cryptographique) conforme à la Default Domain Policy (12 car. + complexité) ;
      6. crée le compte (activé, changement de mot de passe obligatoire à la 1re connexion) ;
      7. l'ajoute au groupe global GG_<Site>_<Profil> (créé dans OU=Groupes,OU=<Site> s'il n'existe pas).

    Sécurité des mots de passe ("hashing MDP") :
      - aucun mot de passe en clair n'est écrit dans le journal ni dans le rapport ;
      - le rapport contient uniquement l'empreinte SHA-256 du mot de passe initial (traçabilité :
        on peut vérifier qu'un mot de passe remis correspond bien à celui généré, sans le stocker) ;
      - les mots de passe en clair ne sont exportés que si -ExportPasswords est précisé, dans un
        fichier séparé dont les droits NTFS sont limités aux Administrateurs (à remettre puis supprimer).

    Gestion des erreurs : try/catch par ligne (une erreur n'arrête pas l'import), journal complet
    (Start-Transcript), rapport CSV ligne par ligne et bilan final. Le mode -WhatIf permet une
    simulation sans aucune modification de l'annuaire.

.PARAMETER CsvPath
    Chemin du fichier CSV (séparateur ';', encodage UTF-8).

.PARAMETER LogDir
    Dossier des journaux et rapports. Par défaut : C:\Scripts\Logs

.PARAMETER ExportPasswords
    Exporte aussi les mots de passe initiaux en clair (fichier à accès restreint).

.EXAMPLE
    .\03_Import-Utilisateurs-CSV.ps1 -CsvPath C:\Scripts\N2_Import-utilisateurs.csv -WhatIf
    Simulation : affiche ce qui serait fait, sans rien créer.

.EXAMPLE
    .\03_Import-Utilisateurs-CSV.ps1 -CsvPath C:\Scripts\N2_Import-utilisateurs.csv -ExportPasswords
    Import réel avec export protégé des mots de passe initiaux.

.NOTES
    Auteur  : TP AD DS - ESUP (script généré avec l'assistance d'une IA, voir Docs/Prompts-IA.md)
    Prérequis : module ActiveDirectory (RSAT), droits d'administration du domaine, PowerShell 5.1+
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$CsvPath,

    [string]$LogDir = "C:\Scripts\Logs",

    [switch]$ExportPasswords
)

# ------------------------------------------------------------------------------------------
# 0. Paramètres du référentiel ESUP
# ------------------------------------------------------------------------------------------
$SitesValides    = @("PARIS", "LYON", "NANTES")
$ProfilsValides  = @("Etudiants", "Intervenants", "Administration", "IT")
$ColonnesRequises = @("Prenom", "Nom", "Site", "Profil")
$LongueurMdp     = 16

# ------------------------------------------------------------------------------------------
# 1. Fonctions utilitaires
# ------------------------------------------------------------------------------------------

# Supprime les accents et caractères spéciaux : "Élise Gérard" -> "elise" / "gerard"
function ConvertTo-LoginPart {
    param([string]$Texte)
    $normalise = $Texte.Normalize([Text.NormalizationForm]::FormD)
    $sb = New-Object System.Text.StringBuilder
    foreach ($c in $normalise.ToCharArray()) {
        if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($c) -ne [Globalization.UnicodeCategory]::NonSpacingMark) {
            [void]$sb.Append($c)
        }
    }
    return ($sb.ToString().ToLower() -replace "[^a-z0-9\-]", "")
}

# Mot de passe aléatoire (générateur cryptographique) contenant au moins
# 1 majuscule, 1 minuscule, 1 chiffre et 1 caractère spécial.
function New-RandomPassword {
    param([int]$Longueur = 16)
    $classes = @(
        "ABCDEFGHJKLMNPQRSTUVWXYZ",    # sans I et O (confusion avec 1 et 0)
        "abcdefghijkmnopqrstuvwxyz",   # sans l
        "23456789",
        "!@#$%*+-=?"
    )
    $tous = -join $classes
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $octet = New-Object byte[] 1
    function Get-RandomChar([string]$jeu) {
        $rng.GetBytes($octet)
        return $jeu[$octet[0] % $jeu.Length]
    }
    $chars = New-Object System.Collections.Generic.List[char]
    foreach ($jeu in $classes) { $chars.Add((Get-RandomChar $jeu)) }          # 1 de chaque classe
    while ($chars.Count -lt $Longueur) { $chars.Add((Get-RandomChar $tous)) } # complément
    # Mélange (Fisher-Yates) pour ne pas avoir les 4 classes toujours au début
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $rng.GetBytes($octet); $j = $octet[0] % ($i + 1)
        $tmp = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $tmp
    }
    $rng.Dispose()
    return -join $chars
}

# Empreinte SHA-256 (hexadécimal) d'une chaîne
function Get-Sha256 {
    param([string]$Texte)
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Texte))
    $sha.Dispose()
    return ([BitConverter]::ToString($hash) -replace "-", "").ToLower()
}

# Ajoute une ligne au rapport et l'affiche en couleur
function Add-Resultat {
    param($Ligne, $Login, $Statut, $Message, $Hash = "")
    $couleur = switch ($Statut) { "CREE" { "Green" } "SIMULATION" { "Cyan" } "IGNORE" { "Yellow" } default { "Red" } }
    Write-Host ("[{0,-10}] L{1,-3} {2,-22} {3}" -f $Statut, $Ligne, $Login, $Message) -ForegroundColor $couleur
    $script:Rapport.Add([PSCustomObject]@{
        Ligne = $Ligne; Login = $Login; Statut = $Statut; Message = $Message; EmpreinteSHA256 = $Hash
    })
}

# ------------------------------------------------------------------------------------------
# 2. Préparation : module AD, dossier de logs, journal, lecture et contrôle du CSV
# ------------------------------------------------------------------------------------------
try {
    Import-Module ActiveDirectory -ErrorAction Stop
} catch {
    Write-Host "ERREUR : module ActiveDirectory introuvable (installer RSAT AD DS)." -ForegroundColor Red
    exit 1
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force -WhatIf:$false | Out-Null }
$horodatage   = Get-Date -Format "yyyyMMdd_HHmmss"
$fichierLog   = Join-Path $LogDir "Import_$horodatage.log"
$fichierRapport = Join-Path $LogDir "Import_${horodatage}_rapport.csv"
Start-Transcript -Path $fichierLog -Force -WhatIf:$false | Out-Null

$Rapport   = New-Object System.Collections.Generic.List[object]
$MotsDePasse = New-Object System.Collections.Generic.List[object]

try {
    if (-not (Test-Path $CsvPath)) { throw "Fichier CSV introuvable : $CsvPath" }

    $donnees = @(Import-Csv -Path $CsvPath -Delimiter ";" -Encoding UTF8)
    if ($donnees.Count -eq 0) { throw "Le fichier CSV est vide." }

    $colonnes = $donnees[0].PSObject.Properties.Name
    $manquantes = $ColonnesRequises | Where-Object { $colonnes -notcontains $_ }
    if ($manquantes) { throw "Colonnes manquantes dans le CSV : $($manquantes -join ', ')" }

    $DomainDN = (Get-ADDomain).DistinguishedName
    $UpnSuffix = (Get-ADDomain).DNSRoot
    $modeSimulation = [bool]$WhatIfPreference

    Write-Host "`n=== Import de $($donnees.Count) lignes depuis $CsvPath ===" -ForegroundColor Cyan
    if ($modeSimulation) { Write-Host "*** MODE SIMULATION (-WhatIf) : aucune modification ***`n" -ForegroundColor Cyan }

    $loginsVus = @{}
    $numLigne = 1   # ligne 1 = en-tête

    # --------------------------------------------------------------------------------------
    # 3. Traitement ligne par ligne
    # --------------------------------------------------------------------------------------
    foreach ($u in $donnees) {
        $numLigne++
        $login = ""
        try {
            $prenom = "$($u.Prenom)".Trim()
            $nom    = "$($u.Nom)".Trim()
            $site   = "$($u.Site)".Trim().ToUpper()
            $profil = "$($u.Profil)".Trim()

            # 3.1 Validation des données
            if (-not $prenom -or -not $nom) { Add-Resultat $numLigne "-" "ERREUR" "Prénom ou nom manquant"; continue }
            if ($SitesValides -notcontains $site) { Add-Resultat $numLigne "-" "ERREUR" "Site inconnu : '$site'"; continue }
            $profilOk = $ProfilsValides | Where-Object { $_ -ieq $profil }
            if (-not $profilOk) { Add-Resultat $numLigne "-" "ERREUR" "Profil inconnu : '$profil'"; continue }
            $profil = $profilOk

            # 3.2 Construction du login (sAMAccountName limité à 20 caractères)
            $login = "$(ConvertTo-LoginPart $prenom).$(ConvertTo-LoginPart $nom)"
            if ($login.Length -gt 20) { $login = $login.Substring(0, 20) }

            # 3.3 Doublons
            if ($loginsVus.ContainsKey($login)) { Add-Resultat $numLigne $login "IGNORE" "Doublon dans le CSV (déjà vu ligne $($loginsVus[$login]))"; continue }
            $loginsVus[$login] = $numLigne
            if (Get-ADUser -Filter "SamAccountName -eq '$login'" -ErrorAction SilentlyContinue) {
                Add-Resultat $numLigne $login "IGNORE" "Compte déjà existant dans l'AD"; continue
            }

            # 3.4 OU cible et groupe
            $ouCible = "OU=$profil,OU=Utilisateurs,OU=$site,OU=ESUP,$DomainDN"
            if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$ouCible'" -ErrorAction SilentlyContinue)) {
                Add-Resultat $numLigne $login "ERREUR" "OU cible inexistante : $ouCible"; continue
            }
            $nomGroupe = "GG_${site}_$profil"
            $ouGroupes = "OU=Groupes,OU=$site,OU=ESUP,$DomainDN"
            if (-not (Get-ADGroup -Filter "Name -eq '$nomGroupe'" -ErrorAction SilentlyContinue)) {
                if ($PSCmdlet.ShouldProcess($nomGroupe, "Créer le groupe global dans $ouGroupes")) {
                    New-ADGroup -Name $nomGroupe -SamAccountName $nomGroupe -GroupScope Global -GroupCategory Security `
                        -Path $ouGroupes -Description "Utilisateurs $profil du site $site" -ErrorAction Stop
                    Write-Host "           Groupe $nomGroupe créé" -ForegroundColor DarkGreen
                }
            }

            # 3.5 Mot de passe + empreinte
            $mdp  = New-RandomPassword -Longueur $LongueurMdp
            $hash = Get-Sha256 $mdp

            # 3.6 Création du compte
            if ($PSCmdlet.ShouldProcess($login, "Créer l'utilisateur dans $ouCible")) {
                $params = @{
                    Name                  = "$prenom $nom"
                    GivenName             = $prenom
                    Surname               = $nom
                    DisplayName           = "$prenom $nom"
                    SamAccountName        = $login
                    UserPrincipalName     = "$login@$UpnSuffix"
                    Path                  = $ouCible
                    Department            = $profil
                    Office                = $site
                    Title                 = "$($u.Fonction)".Trim()
                    Description           = "$profil - $site (import CSV $horodatage)"
                    AccountPassword       = (ConvertTo-SecureString $mdp -AsPlainText -Force)
                    Enabled               = $true
                    ChangePasswordAtLogon = $true
                    ErrorAction           = "Stop"
                }
                New-ADUser @params
                Add-ADGroupMember -Identity $nomGroupe -Members $login -ErrorAction Stop
                Add-Resultat $numLigne $login "CREE" "-> $profil / $site, membre de $nomGroupe" $hash
                $MotsDePasse.Add([PSCustomObject]@{ Login = $login; NomComplet = "$prenom $nom"; MotDePasseInitial = $mdp })
            } else {
                Add-Resultat $numLigne $login "SIMULATION" "Serait créé dans $profil / $site + $nomGroupe"
            }
        }
        catch {
            Add-Resultat $numLigne $login "ERREUR" $_.Exception.Message
        }
        finally {
            $mdp = $null   # on ne garde pas le mot de passe en mémoire plus que nécessaire
        }
    }

    # --------------------------------------------------------------------------------------
    # 4. Rapport, export protégé des mots de passe, bilan
    # --------------------------------------------------------------------------------------
    $Rapport | Export-Csv -Path $fichierRapport -Delimiter ";" -NoTypeInformation -Encoding UTF8 -WhatIf:$false

    if ($ExportPasswords -and $MotsDePasse.Count -gt 0) {
        $fichierMdp = Join-Path $LogDir "Import_${horodatage}_MDP_CONFIDENTIEL.csv"
        $MotsDePasse | Export-Csv -Path $fichierMdp -Delimiter ";" -NoTypeInformation -Encoding UTF8
        # Droits NTFS : seuls Administrateurs et SYSTEM, héritage coupé
        $acl = Get-Acl $fichierMdp
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in "S-1-5-32-544", "S-1-5-18") {   # BUILTIN\Administrateurs, SYSTEM
            $compte = (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount])
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($compte, "FullControl", "Allow")))
        }
        Set-Acl -Path $fichierMdp -AclObject $acl
        Write-Host "`nMots de passe initiaux exportés (accès Administrateurs uniquement) : $fichierMdp" -ForegroundColor Magenta
        Write-Host "-> A remettre aux utilisateurs puis SUPPRIMER ce fichier." -ForegroundColor Magenta
    }

    $bilan = $Rapport | Group-Object Statut | Sort-Object Name
    Write-Host "`n=== BILAN ===" -ForegroundColor Cyan
    foreach ($b in $bilan) { Write-Host ("{0,-11}: {1}" -f $b.Name, $b.Count) }
    Write-Host "Rapport : $fichierRapport"
    Write-Host "Journal : $fichierLog"
}
catch {
    Write-Host "ERREUR BLOQUANTE : $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    Stop-Transcript | Out-Null
}
