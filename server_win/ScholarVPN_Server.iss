; ============================================================
; ScholarVPN Windows 服务端 · 安装脚本（Inno Setup 6）
;
; 用法：
;   1) 先构建服务端（VS 里生成 Release，PostBuild 会自动 windeployqt）
;      产物在 ..\dist\server_win\，含 Qt / wintun / libcrypto
;   2) ISCC.exe ScholarVPN_Server.iss
;   3) 输出 ..\dist\ScholarVPN_Server_Setup_<版本>.exe
;
; 安装内容：
;   · 程序本体与全部运行库（目标机无需另外装 Qt / VC 运行库 / OpenSSL）
;   · VC++ 2015-2022 x64 运行库（缺失时才静默安装，已装则跳过）
;   · %ProgramData%\ScholarVPN\Server\keys（身份密钥 / 令牌 / 准入表），
;     并收紧 ACL 为 SYSTEM + Administrators（私钥不能给普通用户读）
;   · 防火墙放行 UDP/TCP 51820
;
; 不做的事（按部署环境决定，写进安装包反而会坑人）：
;   · 不自动开 IP 转发 / NAT —— WinNAT 只有 Windows Server 提供，
;     客户机系统要走上游 NAT，装完请在界面「网络」里检查
;   · 不注册开机自启 —— 当前是带界面的程序，需要管理员会话
; ============================================================

#define MyAppName "ScholarVPN 服务端"
#define MyAppVersion "1.7.3"
#define MyAppPublisher "ScholarVPN"
#define MyAppExeName "ScholarVPN_Server.exe"
; 源目录：默认取 dist 里的完整运行目录；也可改成 "..\bin\x64\Release"
#define SrcDir "..\dist\server_win"
; VC++ 运行库：从 VS 的 VC\Redist\MSVC\<ver> 拷到 third_party，保证可复现
#define VCRedist "..\third_party\vcredist\vc_redist.x64.exe"

[Setup]
; AppId 与服务端单独绑定，别和客户端共用
AppId={{7A3C1E52-8B4D-4F6A-9E21-5C7D0B3A8F14}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
; 建 TUN 网卡、改路由、开 NAT 都要管理员
PrivilegesRequired=admin
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
; 刻意不写 MinVersion：
; 本机 Inno 6.0.4 的 setup 清单未声明 Win10 supportedOS GUID，GetVersionEx 返回 6.2，
; 写 MinVersion=10.0 会在 Server 2019/2022/2025 上误报“此程序不支持此版本的 Windows”。
; 真实版本检查放在 InitializeSetup 里读注册表（CurrentBuildNumber）。
DefaultDirName={autopf}\ScholarVPN Server
DefaultGroupName=ScholarVPN
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
; 覆盖安装时先关掉正在跑的服务端，否则 exe 被占用
CloseApplications=yes
RestartApplications=no
OutputDir=..\dist
OutputBaseFilename=ScholarVPN_Server_Setup_{#MyAppVersion}
VersionInfoVersion={#MyAppVersion}
VersionInfoProductName=ScholarVPN Server
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=ScholarVPN Server Setup
SetupIconFile=..\source\icon.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UsePreviousAppDir=yes

[Languages]
Name: "chinesesimp"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加图标:"; Flags: unchecked
Name: "fwrule"; Description: "在防火墙放行 UDP/TCP 51820（客户端才能连进来）"; GroupDescription: "网络:"; Flags: checkedonce

[Dirs]
; 密钥目录单独放在 ProgramData，卸载不删（里面是服务器身份私钥和准入表）
Name: "{commonappdata}\ScholarVPN\Server\keys"; Permissions: system-full admins-full; Flags: uninsneveruninstall

[Files]
Source: "{#SrcDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.pdb,*.log,*.ini,keys\*,keys"
; 运行库只解到临时目录，装完自动删除，不留在程序目录里
Source: "{#VCRedist}"; DestDir: "{tmp}"; DestName: "vc_redist.x64.exe"; Flags: deleteafterinstall

[INI]
; 让程序默认把密钥写到 ProgramData，而不是 Program Files（那里普通用户不可写）
Filename: "{app}\server_win.ini"; Section: "General"; Key: "keys_dir"; String: "{commonappdata}\ScholarVPN\Server\keys"

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "netsh"; Parameters: "advfirewall firewall add rule name=""ScholarVPN Server (UDP)"" dir=in action=allow protocol=UDP localport=51820 profile=any"; Flags: runhidden waituntilterminated; Tasks: fwrule
Filename: "netsh"; Parameters: "advfirewall firewall add rule name=""ScholarVPN Server (TCP)"" dir=in action=allow protocol=TCP localport=51820 profile=any"; Flags: runhidden waituntilterminated; Tasks: fwrule
Filename: "{app}\{#MyAppExeName}"; Description: "立即启动 {#MyAppName}（会弹 UAC）"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""ScholarVPN Server (UDP)"""; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""ScholarVPN Server (TCP)"""; Flags: runhidden

[UninstallDelete]
; 程序目录里的配置随程序一起删；密钥目录在 ProgramData，刻意保留
Type: files; Name: "{app}\server_win.ini"
Type: filesandordirs; Name: "{app}\logs"

[Code]
{ 系统版本检查。
  Inno 6.0.4 生成的 setup 清单未声明 Win10 supportedOS GUID，GetVersionEx /
  GetWindowsVersionEx 均返回 6.2，MinVersion 与它都不可用；
  改读注册表 CurrentBuildNumber（不受清单影响）。 }
function InitializeSetup(): Boolean;
var
  S: String;
  Build: Integer;
begin
  Result := True;
  if not RegQueryStringValue(HKLM64, 'SOFTWARE\Microsoft\Windows NT\CurrentVersion',
                             'CurrentBuildNumber', S) then
    Exit;   // 读不到就放行，让程序自己在启动时给出更具体的错误

  Build := StrToIntDef(S, 0);
  if (Build > 0) and (Build < 17763) then
  begin
    MsgBox('本程序需要 Windows 10 1809（build 17763）或更高版本。' + #13#10 +
           '服务器请使用 Windows Server 2019 / 2022 / 2025。' + #13#10 + #13#10 +
           '检测到的系统 build：' + S,
           mbCriticalError, MB_OK);
    Result := False;
  end;
end;

{ 是否缺少 VC++ 2015-2022 x64 运行库。
  微软的检测点：HKLM\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64 的 Installed=1 }
function NeedVCRedist(): Boolean;
var
  Installed: Cardinal;
begin
  Result := True;
  if RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64',
                        'Installed', Installed) and (Installed = 1) then
    Result := False;
end;

{ 静默安装 VC++ 运行库。
  退出码：0=成功，3010=成功但需重启，1638=已装有更高版本 —— 三种都视为成功。 }
function InstallVCRedist(): Boolean;
var
  rc: Integer;
  Exe: String;
begin
  if not NeedVCRedist() then
  begin
    Log('VC++ 运行库已存在，跳过安装');
    Result := True;
    Exit;
  end;

  Exe := ExpandConstant('{tmp}\vc_redist.x64.exe');
  if not FileExists(Exe) then
  begin
    Log('vc_redist.x64.exe 未找到，跳过');
    Result := True;
    Exit;
  end;

  Log('开始安装 VC++ 运行库...');
  if not Exec(Exe, '/install /quiet /norestart', '', SW_HIDE,
              ewWaitUntilTerminated, rc) then
  begin
    Log('无法启动 vc_redist.x64.exe');
    Result := False;
    Exit;
  end;

  Log('vc_redist 退出码 = ' + IntToStr(rc));
  Result := (rc = 0) or (rc = 3010) or (rc = 1638);
end;

{ 收紧密钥目录权限：切断继承，只留 SYSTEM 与 Administrators。
  用 SID 而不是组名，非中文/非英文系统上也能对上。 }
function TightenKeysAcl(): Boolean;
var
  KeysDir: String;
  ResultCode: Integer;
begin
  KeysDir := ExpandConstant('{commonappdata}\ScholarVPN\Server\keys');
  Result := Exec(ExpandConstant('{sys}\icacls.exe'),
    '"' + KeysDir + '" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  KeysDir: String;
  AclOk, VcOk: Boolean;
  Msg: String;
begin
  if CurStep <> ssPostInstall then
    Exit;

  VcOk := InstallVCRedist();
  KeysDir := ExpandConstant('{commonappdata}\ScholarVPN\Server\keys');
  AclOk := TightenKeysAcl();

  Msg := '安装完成。' + #13#10 + #13#10;
  if not VcOk then
    Msg := Msg + '警告：VC++ 运行库安装失败，程序可能无法启动。' + #13#10 +
                 '请到微软官网下载 vc_redist.x64.exe 安装后重试。' + #13#10 + #13#10;
  Msg := Msg + '首次启动会在以下目录生成服务器身份密钥和令牌表：' + #13#10;
  Msg := Msg + '  ' + KeysDir + #13#10;
  if not AclOk then
    Msg := Msg + '警告：该目录权限收紧失败，私钥可能对本机其他用户可读，请手动处理。' + #13#10;
  Msg := Msg + #13#10;
  Msg := Msg + '接下来的三步：' + #13#10;
  Msg := Msg + '1) 右键以管理员身份运行「{#MyAppName}」' + #13#10;
  Msg := Msg + '2) 复制「服务器身份公钥」，填进客户端该服务器的「服务器公钥」' + #13#10;
  Msg := Msg + '3) 生成一个「注册令牌」，填进客户端的 RegisterToken' + #13#10 + #13#10;
  Msg := Msg + '如果客户端能连上但打不开网页，点界面「网络」→「检查」：' + #13#10;
  Msg := Msg + '  缺 IP 转发点「启用转发」，缺 NAT 点「配置 NAT」' + #13#10;
  Msg := Msg + '  （NAT 依赖 WinNAT，只在 Windows Server 上可用）';

  MsgBox(Msg, mbInformation, MB_OK);
end;
