{
  config,
  lib,
  pkgs,
  ...
}: let
  inherit (import ../settings.nix {inherit pkgs;}) app dataDir;
  cfg = config.services.abidan.backups;
  wikiUploads = config.services.mediawiki.uploadsDir;
  paths = lib.unique (["${dataDir}/storage" "/var/lib/mediawiki"]
    ++ lib.optional (wikiUploads != null && !(lib.hasPrefix "/var/lib/mediawiki/" wikiUploads)) wikiUploads
    ++ cfg.extraPaths);
  settings = pkgs.writeText "abidan-backup-settings.json" (builtins.toJSON {
    directory = cfg.directory;
    retain = cfg.retain;
    freeReserveBytes = cfg.freeReserveBytes;
    databases = [app config.services.mediawiki.database.name];
    socket = config.services.mysql.settings.mysqld.socket or "/run/mysqld/mysqld.sock";
    inherit paths;
    release = "${dataDir}/current";
    units =
      [
        "nginx.service"
        "phpfpm-${app}.service"
        "phpfpm-mediawiki.service"
        "laravel-queue-worker.service"
      ]
      ++ cfg.extraQuiesceServices;
  });
  producer = pkgs.writeShellApplication {
    name = "abidan-backup";
    runtimeInputs = [pkgs.python3 pkgs.mariadb pkgs.gnutar pkgs.zstd pkgs.systemd];
    text = ''
      exec python3 ${../scripts/abidan-backup.py} "$@" ${settings}
    '';
  };
  reader = pkgs.writeShellScript "abidan-backup-reader" ''
    exec ${pkgs.python3}/bin/python3 ${../scripts/abidan-backup-reader.py} ${lib.escapeShellArg cfg.directory}
  '';
in {
  options.services.abidan.backups = {
    enable = lib.mkEnableOption "daily Archive and MediaWiki recovery bundles";
    directory = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/abidan-backups";
      description = "Server-side staging and completed backup directory.";
    };
    schedule = lib.mkOption {
      type = lib.types.str;
      default = "*-*-* 01:00:00";
    };
    retain = lib.mkOption {
      type = lib.types.ints.positive;
      default = 3;
      description = "Completed backups retained on the server.";
    };
    freeReserveBytes = lib.mkOption {
      type = lib.types.ints.positive;
      default = 1024 * 1024 * 1024;
      description = "Abort capture before its output consumes this much remaining disk space.";
    };
    authorizedKeys = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Public keys allowed to list and fetch completed backups, without shell access.";
    };
    extraPaths = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Additional persistent paths to include.";
    };
    extraQuiesceServices = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Additional writers to stop during capture and restart afterwards if previously active.";
    };
    failureUnits = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Notification units started when backup or writer recovery fails.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion =
          lib.hasPrefix "/" cfg.directory
          && cfg.directory != "/"
          && lib.all (path:
            path
            != "/"
            && lib.hasPrefix "/" path
            && cfg.directory != path
            && !(lib.hasPrefix "${lib.removeSuffix "/" path}/" cfg.directory))
          paths;
        message = "Abidan backup paths must be absolute, non-root, and must not contain the backup destination.";
      }
    ];
    users.groups.abidan-backup = {};
    users.users.abidan-backup = {
      isSystemUser = true;
      group = "abidan-backup";
      shell = pkgs.bash;
      openssh.authorizedKeys.keys = map (key: "restrict ${key}") cfg.authorizedKeys;
    };
    services.openssh.extraConfig = ''
      Match User abidan-backup
        AuthenticationMethods publickey
        ForceCommand ${reader}
        DisableForwarding yes
        PermitTTY no
        PermitUserRC no
      Match all
    '';
    systemd.tmpfiles.rules = [
      "d ${cfg.directory} 0750 root abidan-backup - -"
    ];
    systemd.services.abidan-backup = {
      description = "Capture Archive and MediaWiki databases and persistent files";
      requires = ["mysql.service"];
      # Persistent timers must not capture while application units are still
      # being started during boot. Do not order after individual writers:
      # ExecStopPost needs to be able to start them while this unit stops.
      after = ["mysql.service" "multi-user.target"];
      onFailure = cfg.failureUnits;
      unitConfig.RequiresMountsFor = [cfg.directory dataDir "/var/lib/mediawiki"];
      serviceConfig = {
        Type = "oneshot";
        User = "root";
        Group = "abidan-backup";
        UMask = "0027";
        RuntimeDirectory = "abidan-backup";
        RuntimeDirectoryMode = "0700";
        ExecStartPre = "${lib.getExe producer} resume";
        ExecStart = "${lib.getExe producer} create";
        ExecStopPost = "${lib.getExe producer} resume";
        TimeoutStartSec = "6h";
        TimeoutStopSec = "10min";
        Nice = 10;
        IOSchedulingClass = "idle";
        PrivateTmp = true;
        ProtectHome = true;
      };
    };
    systemd.timers.abidan-backup = {
      wantedBy = ["timers.target"];
      timerConfig = {
        OnCalendar = cfg.schedule;
        Persistent = true;
      };
    };
  };
}
