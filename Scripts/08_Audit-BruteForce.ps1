<#
.SYNOPSIS
    Audit de sécurité automatisé : détection des attaques par force brute sur l'Active Directory esup.local
    à partir des journaux de sécurité des contrôleurs de domaine (TP AD DS - Niveau 3).

.DESCRIPTION
    1. Collecte, sur CHAQUE contrôleur de domaine (Invoke-Command / WinRM), les événements du journal Sécurité :
         4625  Échec d'ouverture de session
         4768  Demande de ticket Kerberos (TGT) — en échec 0x6 = compte inconnu
         4771  Échec de pré-authentification Kerberos (0x18 = mauvais mot de passe)
         4776  Échec de validation des identifiants NTLM (0xC000006A mauvais mot de passe, 0xC0000064 compte inconnu)
         4740  Compte verrouillé
    2. Normalise chaque événement : date, DC, ID, compte, source (IP ou poste), code d'erreur, motif.
    3. Applique des règles de détection :
         FORCE BRUTE       : >= SeuilForceBrute échecs sur un même compte dans une fenêtre de FenetreMinutes
         PULVÉRISATION     : une même source échoue sur >= SeuilPulverisation comptes différents
         ÉNUMÉRATION       : tentatives sur des comptes inexistants
         COMPTE PRIVILÉGIÉ : tout échec sur un membre de « Admins du domaine » / « Administrateurs »
         VERROUILLAGE      : chaque 4740
    4. Attribue une criticité, puis produit un rapport d'audit HTML + CSV horodaté et un résumé console.

    Prérequis : stratégie d'audit avancée activée sur les DC (Validation des informations d'identification,
    Service d'authentification Kerberos, Ouverture de session : Échec ; Gestion des comptes d'utilisateur : Succès),
    exécution en Admin du domaine.

.EXAMPLE
    .\08_Audit-BruteForce.ps1                    # dernières 24 h, tous les DC
    .\08_Audit-BruteForce.ps1 -Heures 2 -SeuilForceBrute 5

.NOTES
    Script généré avec l'assistance d'une IA (voir Docs/Prompts-IA.md).
#>
[CmdletBinding()]
param(
    [int]$Heures = 24,
    [int]$SeuilForceBrute = 5,
    [int]$FenetreMinutes = 10,
    [int]$SeuilPulverisation = 5,
    [string]$DossierRapport = "C:\Scripts\Rapports"
)

Import-Module ActiveDirectory -ErrorAction Stop
$debut = (Get-Date).AddHours(-$Heures)
$horodatage = Get-Date -Format "yyyyMMdd_HHmmss"
if (-not (Test-Path $DossierRapport)) { New-Item -ItemType Directory -Path $DossierRapport -Force | Out-Null }

$motifs = @{
    "0x18" = "Mauvais mot de passe (Kerberos)"; "0x6" = "Compte inconnu (Kerberos)"; "0x12" = "Compte désactivé/verrouillé (Kerberos)"
    "0xc000006a" = "Mauvais mot de passe"; "0xc0000064" = "Compte inexistant"; "0xc0000234" = "Compte verrouillé"
    "0xc0000072" = "Compte désactivé"; "0xc000006d" = "Échec d'authentification"
}

# ---------------------------------------------------------------------------------------------
# 1. Collecte sur chaque DC
# ---------------------------------------------------------------------------------------------
$dcs = (Get-ADDomainController -Filter *).HostName
Write-Host "`n=== AUDIT BRUTE-FORCE AD : $($dcs -join ', ') — depuis $($debut.ToString('dd/MM/yyyy HH:mm')) ===" -ForegroundColor Cyan

$collecte = {
    param($Debut)
    $filtre = @{ LogName = "Security"; Id = 4625, 4768, 4771, 4776, 4740; StartTime = $Debut }
    $evts = Get-WinEvent -FilterHashtable $filtre -ErrorAction SilentlyContinue
    foreach ($e in $evts) {
        $x = [xml]$e.ToXml(); $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        $statut = if ($d.SubStatus -and $d.SubStatus -ne "0x0") { $d.SubStatus } elseif ($d.Status) { $d.Status } else { "" }
        $source = if ($e.Id -eq 4740) { $d.TargetDomainName }                       # 4740 : poste appelant
                  elseif ($d.IpAddress -and $d.IpAddress -ne "-") { $d.IpAddress -replace "^::ffff:", "" }
                  elseif ($d.Workstation) { $d.Workstation } elseif ($d.WorkstationName) { $d.WorkstationName } else { "?" }
        [PSCustomObject]@{
            Date = $e.TimeCreated; DC = $env:COMPUTERNAME; Id = $e.Id
            Compte = ("$($d.TargetUserName)").ToLower(); Source = $source; Statut = ("$statut").ToLower()
        }
    }
}

$evenements = New-Object System.Collections.Generic.List[object]
foreach ($dc in $dcs) {
    try {
        $res = @(Invoke-Command -ComputerName $dc -ScriptBlock $collecte -ArgumentList $debut -ErrorAction Stop)
        $res | ForEach-Object { $evenements.Add(($_ | Select-Object Date, DC, Id, Compte, Source, Statut)) }
        Write-Host ("[+] {0,-20} {1} événement(s) collecté(s)" -f $dc, $res.Count) -ForegroundColor Green
    } catch {
        Write-Host ("[!] {0,-20} injoignable : {1}" -f $dc, $_.Exception.Message) -ForegroundColor Red
    }
}

# On ne garde que les ÉCHECS (4768 et 4776 journalisent aussi des succès avec le statut 0x0)
$echecs = @($evenements | Where-Object { $_.Id -ne 4740 -and $_.Statut -and $_.Statut -ne "0x0" -and $_.Compte -notmatch '\$$' })
$verrouillages = @($evenements | Where-Object Id -eq 4740)
foreach ($e in $echecs) { $e | Add-Member -NotePropertyName Motif -NotePropertyValue ($(if ($motifs[$e.Statut]) { $motifs[$e.Statut] } else { "Code $($e.Statut)" })) -Force }

# ---------------------------------------------------------------------------------------------
# 2. Règles de détection
# ---------------------------------------------------------------------------------------------
$alertes = New-Object System.Collections.Generic.List[object]
function Add-Alerte($Criticite, $Type, $Cible, $Source, $Nombre, $Premier, $Dernier, $Detail) {
    $alertes.Add([PSCustomObject]@{ Criticite = $Criticite; Type = $Type; Cible = $Cible; Source = $Source; Nombre = $Nombre
        Premier = $Premier; Dernier = $Dernier; Detail = $Detail })
}

# Comptes privilégiés
$privilegies = @()
foreach ($g in "Admins du domaine", "Administrateurs", "Domain Admins", "Administrators") {
    try { $privilegies += (Get-ADGroupMember $g -Recursive -ErrorAction Stop | Where-Object objectClass -eq "user").SamAccountName } catch {}
}
$privilegies = $privilegies | ForEach-Object { $_.ToLower() } | Select-Object -Unique
$comptesAD = @{}; Get-ADUser -Filter * | ForEach-Object { $comptesAD[$_.SamAccountName.ToLower()] = $true }

# a) Force brute : fenêtre glissante par compte
foreach ($grp in ($echecs | Where-Object { $comptesAD[$_.Compte] } | Group-Object Compte)) {
    $liste = @($grp.Group | Sort-Object Date)
    $max = 0; $j = 0
    for ($i = 0; $i -lt $liste.Count; $i++) {
        while ($liste[$i].Date - $liste[$j].Date -gt [TimeSpan]::FromMinutes($FenetreMinutes)) { $j++ }
        $max = [Math]::Max($max, $i - $j + 1)
    }
    if ($max -ge $SeuilForceBrute) {
        $crit = if ($privilegies -contains $grp.Name) { "CRITIQUE" } else { "ÉLEVÉE" }
        Add-Alerte $crit "Force brute" $grp.Name (($liste.Source | Select-Object -Unique) -join ", ") $liste.Count `
            $liste[0].Date $liste[-1].Date "$max échecs en moins de $FenetreMinutes min (seuil $SeuilForceBrute)"
    }
}

# b) Pulvérisation : une source, beaucoup de comptes différents
foreach ($grp in ($echecs | Group-Object Source)) {
    $comptes = @($grp.Group.Compte | Select-Object -Unique)
    if ($comptes.Count -ge $SeuilPulverisation) {
        $l = @($grp.Group | Sort-Object Date)
        Add-Alerte "ÉLEVÉE" "Pulvérisation de mots de passe" "$($comptes.Count) comptes" $grp.Name $l.Count $l[0].Date $l[-1].Date `
            ("Comptes visés : " + (($comptes | Select-Object -First 10) -join ", ") + $(if ($comptes.Count -gt 10) { "…" }))
    }
}

# c) Énumération : comptes qui n'existent pas dans l'AD
$inconnus = @($echecs | Where-Object { -not $comptesAD[$_.Compte] })
if ($inconnus.Count -gt 0) {
    $l = @($inconnus | Sort-Object Date)
    Add-Alerte "MOYENNE" "Énumération de comptes" (($inconnus.Compte | Select-Object -Unique) -join ", ") `
        (($inconnus.Source | Select-Object -Unique) -join ", ") $l.Count $l[0].Date $l[-1].Date "Tentatives sur des comptes inexistants"
}

# d) Comptes privilégiés visés (même sous le seuil)
foreach ($grp in ($echecs | Where-Object { $privilegies -contains $_.Compte } | Group-Object Compte)) {
    if (-not ($alertes | Where-Object { $_.Type -eq "Force brute" -and $_.Cible -eq $grp.Name })) {
        $l = @($grp.Group | Sort-Object Date)
        Add-Alerte "CRITIQUE" "Échecs sur compte privilégié" $grp.Name (($l.Source | Select-Object -Unique) -join ", ") $l.Count $l[0].Date $l[-1].Date "Compte membre d'un groupe d'administration"
    }
}

# e) Verrouillages
foreach ($v in $verrouillages | Sort-Object Date) {
    Add-Alerte "ÉLEVÉE" "Compte verrouillé (4740)" $v.Compte $v.Source 1 $v.Date $v.Date "Seuil de verrouillage de la Default Domain Policy atteint (DC : $($v.DC))"
}

$ordre = @{ "CRITIQUE" = 0; "ÉLEVÉE" = 1; "MOYENNE" = 2 }
$alertes = @($alertes | Sort-Object { $ordre[$_.Criticite] }, Premier)

# ---------------------------------------------------------------------------------------------
# 3. Rapports
# ---------------------------------------------------------------------------------------------
$csv  = Join-Path $DossierRapport "Audit_BruteForce_$horodatage.csv"
$html = Join-Path $DossierRapport "Audit_BruteForce_$horodatage.html"
$alertes | Export-Csv $csv -Delimiter ";" -NoTypeInformation -Encoding UTF8

$parCompte = $echecs | Group-Object Compte | Sort-Object Count -Descending | Select-Object -First 10
$parSource = $echecs | Group-Object Source | Sort-Object Count -Descending | Select-Object -First 10
$couleurs = @{ "CRITIQUE" = "#b3261e"; "ÉLEVÉE" = "#c25e00"; "MOYENNE" = "#8a6d00" }
function Enc($t) { [System.Net.WebUtility]::HtmlEncode("$t") }

$lignesAlertes = if ($alertes.Count) {
    ($alertes | ForEach-Object { "<tr><td><span class='b' style='background:$($couleurs[$_.Criticite])'>$($_.Criticite)</span></td><td>$(Enc $_.Type)</td><td>$(Enc $_.Cible)</td><td>$(Enc $_.Source)</td><td>$($_.Nombre)</td><td>$($_.Premier.ToString('dd/MM HH:mm:ss'))</td><td>$($_.Dernier.ToString('dd/MM HH:mm:ss'))</td><td>$(Enc $_.Detail)</td></tr>" }) -join "`n"
} else { "<tr><td colspan='8'>Aucune alerte sur la période.</td></tr>" }
$lignesComptes = ($parCompte | ForEach-Object { "<tr><td>$(Enc $_.Name)</td><td>$($_.Count)</td></tr>" }) -join "`n"
$lignesSources = ($parSource | ForEach-Object { "<tr><td>$(Enc $_.Name)</td><td>$($_.Count)</td></tr>" }) -join "`n"
$nbCrit = @($alertes | Where-Object Criticite -eq "CRITIQUE").Count
$nbElev = @($alertes | Where-Object Criticite -eq "ÉLEVÉE").Count
$verdict = if ($nbCrit) { "Risque CRITIQUE : action immédiate requise" } elseif ($nbElev) { "Risque ÉLEVÉ : attaque par mot de passe détectée" } elseif ($alertes.Count) { "Risque MODÉRÉ" } else { "Aucune activité suspecte" }

@"
<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Audit brute-force esup.local</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1d1d1f;background:#fff}h1{margin:0 0 4px}h2{margin-top:28px;border-bottom:2px solid #ddd;padding-bottom:4px}
.meta{color:#555}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}.card{border:1px solid #ddd;border-radius:8px;padding:12px 16px;min-width:140px}
.card b{display:block;font-size:26px}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f3f3f5}.b{color:#fff;border-radius:4px;padding:2px 6px;font-weight:600;font-size:12px}.v{font-size:18px;font-weight:600;margin-top:8px}</style></head><body>
<h1>Rapport d'audit de sécurité — attaques par mot de passe</h1>
<div class="meta">Domaine esup.local · Contrôleurs analysés : $($dcs -join ', ') · Période : $($debut.ToString('dd/MM/yyyy HH:mm')) → $((Get-Date).ToString('dd/MM/yyyy HH:mm')) · Généré par $env:USERNAME sur $env:COMPUTERNAME</div>
<div class="v">$verdict</div>
<div class="cards"><div class="card"><b>$($echecs.Count)</b>échecs d'authentification</div><div class="card"><b>$($verrouillages.Count)</b>verrouillages (4740)</div>
<div class="card"><b>$($alertes.Count)</b>alertes</div><div class="card"><b>$nbCrit</b>critiques</div></div>
<h2>Alertes</h2><table><tr><th>Criticité</th><th>Type</th><th>Cible</th><th>Source</th><th>Nb</th><th>Premier</th><th>Dernier</th><th>Détail</th></tr>
$lignesAlertes</table>
<h2>Comptes les plus visés</h2><table><tr><th>Compte</th><th>Échecs</th></tr>$lignesComptes</table>
<h2>Sources les plus actives</h2><table><tr><th>Source (IP / poste)</th><th>Échecs</th></tr>$lignesSources</table>
<h2>Recommandations</h2><ul>
<li>Vérifier les postes sources listés et isoler ceux qui ne correspondent pas à un usage légitime.</li>
<li>Réinitialiser le mot de passe des comptes visés par une force brute, puis les déverrouiller (Unlock-ADAccount).</li>
<li>Maintenir le seuil de verrouillage (5 échecs / 30 min) et la complexité de 12 caractères de la Default Domain Policy.</li>
<li>Surveiller en priorité les comptes privilégiés ; utiliser des comptes d'administration distincts des comptes nominatifs.</li>
</ul><p class="meta">Règles : force brute ≥ $SeuilForceBrute échecs / $FenetreMinutes min sur un compte · pulvérisation ≥ $SeuilPulverisation comptes depuis une même source · énumération = comptes inexistants · Événements 4625, 4771, 4776, 4740.</p>
</body></html>
"@ | Out-File $html -Encoding UTF8

Write-Host "`n=== RÉSULTAT : $verdict ===" -ForegroundColor $(if ($nbCrit -or $nbElev) { "Red" } else { "Green" })
Write-Host "Échecs : $($echecs.Count)   Verrouillages : $($verrouillages.Count)   Alertes : $($alertes.Count)`n"
$alertes | Format-Table Criticite, Type, Cible, Source, Nombre, @{n = "Premier"; e = { $_.Premier.ToString("HH:mm:ss") } } -AutoSize
Write-Host "Rapport HTML : $html"
Write-Host "Export CSV   : $csv"
