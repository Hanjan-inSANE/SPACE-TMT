param([Parameter(Mandatory=$true)][string]$Template,[Parameter(Mandatory=$true)][string]$Model)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.Serialization
$app = $env:MS_TMT_HOME
if (!$app) {throw 'Set MS_TMT_HOME to the installed Microsoft Threat Modeling Tool directory containing its assemblies.'}
foreach ($name in @('System.Collections.Immutable.dll','ThreatModeling.Common.dll','ThreatModeling.Model.dll','ThreatModeling.ExternalStorage.dll','ThreatModeling.ExternalStorage.Local.dll')) {
  $assembly = [System.Reflection.Assembly]::LoadFrom((Join-Path $app $name))
  if ($name -eq 'ThreatModeling.ExternalStorage.dll') { $storage = $assembly }
}
$modelType = $storage.GetType('ThreatModeling.ExternalStorage.OM.SerializableModelData')
$getSerializer = $modelType.GetMethod('GetSerializer', [System.Reflection.BindingFlags]'Public,NonPublic,Static')
$modelSerializer = $getSerializer.Invoke($null, @())
$modelStream = [System.IO.File]::OpenRead($Model)
try { $modelObject = $modelSerializer.ReadObject($modelStream); Write-Output "TM7_DESERIALIZE_OK $($modelObject.GetType().FullName)" }
finally { $modelStream.Close() }
$templateType = $storage.GetType('ThreatModeling.ExternalStorage.TB.SerializableTBKnowledgeBase')
$root = New-Object System.Xml.Serialization.XmlRootAttribute('KnowledgeBase')
$templateSerializer = New-Object System.Xml.Serialization.XmlSerializer($templateType, $root)
$templateStream = [System.IO.File]::OpenRead($Template)
try { $templateObject = $templateSerializer.Deserialize($templateStream); Write-Output "TB7_DESERIALIZE_OK $($templateObject.GetType().FullName)" }
finally { $templateStream.Close() }
