<#
.SYNOPSIS
    Validation du ciblage des GPO par une boucle WMI sur tous les ordinateurs du domaine (TP AD DS - Niveau 2).

.DESCRIPTION
    Pour chaque ordinateur de l'OU ESUP (et, pour comparaison, des contrôleurs de domaine), le script :
      1. teste la joignabilité réseau (ping) ;
      2. ouvre une session WMI à distance (CIM sur DCOM) ;
      3. lit Win32_OperatingSystem : système, version et ProductType (1 = poste, 2 = DC, 3 = serveur)
         -> c'est exactement le critère du filtre WMI « WMI-Postes-Clients » (ProductType = 1) ;
      4. lit les GPO réellement appliquées dans l'espace RSoP (root\rsop\computer, classe RSOP_GPO),
         avec le résultat du filtre WMI (filterAllowed) et du filtrage de sécurité (accessDenied) ;
      5. vérifie la présence du logiciel déployé (Win32_InstalledWin32Program, ex. 7-Zip) ;
      6. compare avec les GPO attendues et produit un statut CONFORME / NON CONFORME / INJOIGNABLE.
    Un rapport CSV est exporté.

    Prérequis côté postes : règle de pare-feu entrante « Infrastructure de gestion Windows (WMI) »
    autorisée (déployée par GPO), et compte exécutant le script administrateur des postes (Admins du domaine).

.PARAMETER GpoAttendues
    GPO ordinateur qui doivent être appliquées sur les postes de travail.

.PARAMETER Logiciel
    Début du nom du logiciel déployé à rechercher (par défaut « 7-Zip »).

.EXAMPLE
    .\05_Validation-GPO-WMI.ps1
#>
[CmdletBinding()]
param(
    [string[]]$GpoAttendues = @("Default Domain Policy", "GPO-Deploiements-Logiciels"),
    [string]$Logiciel = "7-Zip",
    [string]$Rapport = "C:\Scripts\Logs\Validation_GPO_WMI_$(Get-Date -Format yyyyMMdd_HHmmss).csv"
)

Import-Module ActiveDirectory -ErrorAction Stop
$DomainDN = (Get-ADDomain).DistinguishedName
$typesProduit = @{ 1 = "Poste de travail"; 2 = "Controleur de domaine"; 3 = "Serveur membre" }

# Ordinateurs à contrôler : ceux de l'OU ESUP + les DC (témoins : ils ne doivent PAS être ciblés)
$ordinateurs  = @(Get-ADComputer -SearchBase "OU=ESUP,$DomainDN" -Filter * -Properties DistinguishedName)
$ordinateurs += @(Get-ADComputer -SearchBase "OU=Domain Controllers,$DomainDN" -Filter * -Properties DistinguishedName)

Write-Host "`n=== Validation du ciblage GPO par WMI : $($ordinateurs.Count) ordinateur(s) ===`n" -ForegroundColor Cyan
$optionDcom = New-CimSessionOption -Protocol Dcom
$resultats  = New-Object System.Collections.Generic.List[object]

foreach ($pc in $ordinateurs) {
    $nom = $pc.Name
    $ou  = ($pc.DistinguishedName -split ',', 2)[1] -replace ",$DomainDN", ""
    $ligne = [ordered]@{
        Ordinateur = $nom; OU = $ou; Systeme = ""; ProductType = ""; CibleFiltreWMI = ""
        GPOAppliquees = ""; GPOManquantes = ""; Logiciel = ""; Statut = ""; Detail = ""
    }
    $session = $null
    try {
        # 1. Joignabilité (informatif : le pare-feu des postes Windows bloque souvent le ping,
        #    on tente donc WMI dans tous les cas)
        $ping = Test-Connection -ComputerName $nom -Count 1 -Quiet
        if (-not $ping) { $ligne.Detail = "Ping bloqué - " }

        # 2. Session WMI à distance (DCOM)
        $session = New-CimSession -ComputerName $nom -SessionOption $optionDcom -ErrorAction Stop

        # 3. Système et ProductType (critère du filtre WMI)
        $os = Get-CimInstance -CimSession $session -ClassName Win32_OperatingSystem -ErrorAction Stop
        $ligne.Systeme     = "$($os.Caption) ($($os.Version))"
        $ligne.ProductType = "$($os.ProductType) - $($typesProduit[[int]$os.ProductType])"
        $estPoste = ([int]$os.ProductType -eq 1)
        $ligne.CibleFiltreWMI = if ($estPoste) { "OUI" } else { "NON" }

        # 4. GPO appliquées (RSoP mode journalisation) : filtre WMI OK et accès autorisé
        $gpos = @(Get-CimInstance -CimSession $session -Namespace "root\rsop\computer" -ClassName RSOP_GPO -ErrorAction Stop)
        $appliquees = @($gpos | Where-Object { $_.filterAllowed -and -not $_.accessDenied -and $_.Name -ne "Stratégie de groupe locale" -and $_.Name -ne "Local Group Policy" } |
                        Select-Object -ExpandProperty Name -Unique)
        $ligne.GPOAppliquees = $appliquees -join " | "

        # 5. Logiciel déployé
        $prog = @(Get-CimInstance -CimSession $session -ClassName Win32_InstalledWin32Program -Filter "Name LIKE '$Logiciel%'" -ErrorAction SilentlyContinue)
        $ligne.Logiciel = if ($prog.Count -gt 0) { "$($prog[0].Name) $($prog[0].Version)" } else { "absent" }

        # 6. Conformité : un poste doit avoir toutes les GPO attendues ; un DC/serveur ne doit pas recevoir les GPO postes
        if ($estPoste) {
            $manquantes = @($GpoAttendues | Where-Object { $appliquees -notcontains $_ })
            $ligne.GPOManquantes = $manquantes -join " | "
            if ($manquantes.Count -eq 0 -and $prog.Count -gt 0) { $ligne.Statut = "CONFORME" }
            else { $ligne.Statut = "NON CONFORME"; $ligne.Detail += "GPO manquante(s) ou logiciel absent" }
        } else {
            if ($appliquees -contains "GPO-Deploiements-Logiciels") { $ligne.Statut = "NON CONFORME"; $ligne.Detail += "GPO postes appliquée sur un serveur" }
            else { $ligne.Statut = "CONFORME"; $ligne.Detail += "Hors cible du filtre WMI (attendu)" }
        }
    }
    catch {
        $ligne.Statut = "INJOIGNABLE"
        $ligne.Detail += $_.Exception.Message
    }
    finally {
        if ($session) { Remove-CimSession $session }
    }

    $couleur = switch ($ligne.Statut) { "CONFORME" { "Green" } "INJOIGNABLE" { "Yellow" } default { "Red" } }
    Write-Host ("[{0,-12}] {1,-12} Filtre WMI: {2,-4} GPO: {3}" -f $ligne.Statut, $nom, $ligne.CibleFiltreWMI, $ligne.GPOAppliquees) -ForegroundColor $couleur
    if ($ligne.Logiciel) { Write-Host ("               Logiciel : {0}   {1}" -f $ligne.Logiciel, $ligne.Detail) }
    elseif ($ligne.Detail) { Write-Host ("               {0}" -f $ligne.Detail) }
    $resultats.Add([PSCustomObject]$ligne)
}

$dossier = Split-Path $Rapport
if (-not (Test-Path $dossier)) { New-Item -ItemType Directory -Path $dossier -Force | Out-Null }
$resultats | Export-Csv -Path $Rapport -Delimiter ";" -NoTypeInformation -Encoding UTF8

Write-Host "`n=== Synthèse ===" -ForegroundColor Cyan
$resultats | Format-Table Ordinateur, ProductType, CibleFiltreWMI, Logiciel, Statut -AutoSize
Write-Host "Rapport : $Rapport"
