; ClipDrift Windows 安装向导脚本（Inno Setup 6，免管理员权限安装到当前用户目录，强制保留 UTF-8 BOM）

#ifndef AppVersion
  #define AppVersion "0.3.1"
#endif

#ifndef DistDir
  #define DistDir "..\dist\clipdrift-windows-x86_64"
#endif

#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

[Setup]
AppId={{8E4C2F9A-6B13-4D7E-A952-3C01F8E24B77}
AppName=ClipDrift
AppVersion={#AppVersion}
AppVerName=ClipDrift {#AppVersion}
AppPublisher=ClipDrift Open Source
AppPublisherURL=https://github.com/lufe12138/clipdrift
AppSupportURL=https://github.com/lufe12138/clipdrift/issues
AppUpdatesURL=https://github.com/lufe12138/clipdrift/releases
DefaultDirName={autopf}\ClipDrift
DefaultGroupName=ClipDrift
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=ClipDrift-Setup-x86_64
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\clipdrift-ui.exe
UninstallDisplayName=ClipDrift 极轻跨端剪贴板同步
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
CloseApplicationsFilter=*.exe
RestartApplications=no

[Languages]
Name: "default"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式（ClipDrift 设置中心）"; GroupDescription: "附加选项:"
Name: "autostart"; Description: "登录 Windows 时静默自启后台守护（< 6 MB，不弹出设置窗口）"; GroupDescription: "附加选项:"

[Files]
Source: "{#DistDir}\clipdriftd.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\clipdrift-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\docs\*"; DestDir: "{app}\docs"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\ClipDrift"; Filename: "{app}\clipdrift-ui.exe"; Comment: "打开 ClipDrift 跨端剪贴板设置中心"
Name: "{autodesktop}\ClipDrift"; Filename: "{app}\clipdrift-ui.exe"; Tasks: desktopicon; Comment: "打开 ClipDrift 跨端剪贴板设置中心"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "ClipDrift"; ValueData: """{app}\clipdriftd.exe"""; Tasks: autostart; Flags: uninsdeletevalue

[Run]
Filename: "{app}\clipdrift-ui.exe"; Description: "立即启动 ClipDrift 设置中心"; Flags: nowait postinstall skipifsilent
Filename: "{app}\clipdriftd.exe"; Flags: nowait skipifnotsilent
Filename: "{app}\clipdrift-ui.exe"; Flags: nowait skipifnotsilent; Check: ShouldReopenUiAfterSilentUpdate

[Code]
function ShouldReopenUiAfterSilentUpdate(): Boolean;
var
  I: Integer;
begin
  Result := True;
  for I := 1 to ParamCount do
  begin
    if CompareText(ParamStr(I), '/verysilent') = 0 then
    begin
      Result := False;
      Break;
    end;
  end;
end;

procedure StopRunningClipDrift();
var
  ResultCode: Integer;
  DaemonExe: String;
begin
  { 先通过 `clipdriftd.exe stop` 本地 IPC 通知后台优雅断开连接、注销热键并释放文件锁，再兜底强杀残留进程 }
  DaemonExe := ExpandConstant('{app}\clipdriftd.exe');
  if FileExists(DaemonExe) then
  begin
    Exec(DaemonExe, 'stop', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(250);
  end;
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM clipdrift-ui.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM clipdriftd.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(250);
end;

function IsWebView2Installed(): Boolean;
var
  Ver: String;
begin
  Result :=
    (RegQueryStringValue(HKLM64, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0')) or
    (RegQueryStringValue(HKLM32, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0')) or
    (RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0'));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningClipDrift();
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ErrCode: Integer;
begin
  if (CurStep = ssPostInstall) and (not WizardSilent) and (not IsWebView2Installed()) then
  begin
    if MsgBox(
      '检测到当前系统尚未安装 Microsoft Edge WebView2 运行时（ClipDrift 设置界面需要它才能显示窗口）。' + #13#10 +
      '是否立即打开微软官方下载页面安装 WebView2？',
      mbInformation,
      MB_YESNO
    ) = IDYES then
    begin
      ShellExec('open', 'https://developer.microsoft.com/microsoft-edge/webview2/', '', '', SW_SHOWNORMAL, ewNoWait, ErrCode);
    end;
  end;
end;

function InitializeUninstall(): Boolean;
begin
  StopRunningClipDrift();
  RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'ClipDrift');
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  DataDir: String;
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
  begin
    DataDir := ExpandConstant('{userappdata}\ClipDrift');
    if MsgBox(
      '是否同时删除 ClipDrift 的本地配置文件、滚动诊断日志（logs/）以及 Windows 凭据库中保存的同步密码与加密口令？' + #13#10 +
      '（数据目录：' + DataDir + '）',
      mbConfirmation,
      MB_YESNO or MB_DEFBUTTON2
    ) = IDYES then
    begin
      if DirExists(DataDir) then
      begin
        DelTree(DataDir, True, True, True);
      end;
      Exec(ExpandConstant('{sys}\cmdkey.exe'), '/delete:ClipDrift:WebDAV', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Exec(ExpandConstant('{sys}\cmdkey.exe'), '/delete:ClipDrift:Relay', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Exec(ExpandConstant('{sys}\cmdkey.exe'), '/delete:ClipDrift:SyncPassphrase', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end;
  end;
end;
