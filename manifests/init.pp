# @summary Ensure that reasonable PAM security options are applied.
#
# It also takes into account the global SIMP settings for LDAP and SSSD.
#
# Many options are exposed here that may affect a large number of lower-level
# PAM module settings. This is done to provide continuity across the PAM stack
# where possible.
#
# @param password_check_backend
#   The password checking library to use
#
#   * The default is based on the OS being targeted and is pulled from module
#     data
#
# @param locale_file
#   The path to the `locale` configuration file on the system
#
#   * Explicitly set to `undef` to disable
#
# @param cracklib_difok
#   The number of character changes between the old password and the new
#   password that are enough to accept the new password
#
# @param cracklib_maxrepeat
#   Reject passwords which contain more than this many of the same consecutive
#   characters
#
# @param cracklib_maxsequence
#   Reject passwords which contain monotonic character sequences
#   longer than this
#
#   * The default is 0 which means that this check is disabled. Examples of
#     such sequence are ``12345`` or ``fedcb``
#
#   * Most such passwords will not pass the simplicity check unless the
#     sequence is only a minor part of the password
#
# @param cracklib_maxclassrepeat
#   Reject passwords which contain more than this many consecutive characters
#   of the **same class**
#
#   * Character classes include:
#       * Upper Case
#       * Lower Case
#       * Digit
#       * Special Character
#
# @param cracklib_gecoscheck
#   Check whether the words from the GECOS field (usually full name of the user)
#   longer than 3 characters in straight or reversed form are contained in the
#   new password
#
# @param cracklib_enforce_for_root
#   Enforce all password check settings for the ``root`` user
#
# @param cracklib_dcredit
#   The required credit for having digits in the new password
#
#   * For Positive Integers: If you have less than or N digits, each digit will
#     count +1 towards meeting the current minlen value
#
#   * For Negative Integers: The minimum number of digits that must be met for
#     a new password
#
# @param cracklib_ucredit
#   The required credit for having upper case letters in the new password
#
#   * For Positive Integers: If you have less than or N characters , each
#     character will count +1 towards meeting the current minlen value
#
#   * For Negative Integers: The minimum number of characters that must be met
#     for a new password
#
# @param cracklib_lcredit
#   The required credit for having lower case letters in the new password
#
#   * For Positive Integers: If you have less than or N characters , each
#     character will count +1 towards meeting the current minlen value
#
#   * For Negative Integers: The minimum number of characters that must be met
#     for a new password
#
# @param cracklib_ocredit
#   The required credit for having special characters in the new password
#
#   * For Positive Integers: If you have less than or N characters , each
#     character will count +1 towards meeting the current minlen value
#
#   * For Negative Integers: The minimum number of characters that must be met
#     for a new password
#
# @param cracklib_minclass
#   The minimum number of required classes for the new password
#
#   * The four classes are digits, upper and lower letters and other characters
#
#   * The difference to the credit check is that a specific class if of
#     characters is not required.  Instead N out of four of the classes are
#     required.
#
# @param cracklib_minlen
#   The minimum acceptable size for the new password (plus one if credits are
#   not disabled)
#
# @param cracklib_reject_username
#   Don't let the username be used in password
#
# @param cracklib_retry
#   Prompt user at most N times before returning with error
#
# @param cracklib_retry_in_auth_file
#   Also emit the ``pam_pwquality``/``pam_cracklib`` ``retry`` option on the
#   ``password`` line of the ``system-auth`` and ``password-auth`` files, even
#   on platforms that otherwise enforce it via ``pwquality.conf``.
#
#   * Defaults to ``false``. Set ``true`` only where a platform's STIG requires
#     ``retry`` in the auth files (e.g. Oracle Linux 9, STIG V-271612). This is
#     additive: ``retry`` is still written to ``pwquality.conf`` as well.
#
# @param cracklib_badwords
#   Array of words that must not be contained in the password.
#   These are additional words to the cracklib dictionary check.
#
# @param cracklib_dictpath
#   Path to the cracklib dictionaries. Default is to use the cracklib default.
#
# @param dictcheck
#   If nonzero, check whether the password (with possible modifications)
#   matches a word in a dictionary. Currently the dictionary check is
#   performed using the cracklib library. This option will be ignored
#   unless the OS major version is higher than 7.
#
# @param nullok
#   If true, blank passwords will be allowed for users. DO NOT set this to true
#   unless you and your organization are willing to accept the risks of having
#   accounts with blank passwords.
#
# @param rm_pwquality_conf_d
#   Remove the /etc/security/pwquality.conf.d directory and all contents.
#
#   * This ensures authoritative management of ``pwquality`` without the
#     ability of users to override our settings directly on the system.
#
# @param deny
#   The number of failed attempts before PAM denies a user from logging in.
#
# @param faillock
#   Enable or disable the use of ``faillock``
#
# @param display_account_lock
#   Display to the remote user that their account has been locked.
#
# @param fail_interval
#   Sets the time until the check fails.
#
# @param homedir_umask
#   Sets the file mode creation mask of the user home directories
#
# @param manage_pwhistory_conf
#   If true, password history settings will be managed inside of
#   /etc/security/pwhistory.conf instead of inline in the pam auth files.
#   This parameter will be ignored if the host is EL 7.
#
# @param remember
#   The last N passwords for each user are saved in ``$remember_file``
#   in order to force password change history and keep the user from
#   alternating between the same password too frequently
#
# @param remember_retry
#   Allow this many retries
#
# @param remember_for_root
#   Remember the last ``$remember`` passwords for the root user.
#
# @param remember_file
#   The location for user's remembered passwords to be saved.
#
# @param remember_debug
#   If true, turn on debugging for pwhistory to syslog.
#
# @param even_deny_root
#   Enforce an account lockout for the ``root`` account.
#
# @param root_unlock_time
#   Allow access after N seconds to root account after failed attempt.
#
#   * Has no effect if ``even_deny_root`` is not set
#
# @param hash_algorithm
#   The password hashing algorithm to use
#
# @param rounds
#   Set the optional number of rounds of the ``SHA256``, ``SHA512`` and
#   ``Blowfish`` password hashing algorithms to N
#
# @param uid
#   Allow user logins for users with UID higher than N
#
# @param unlock_time
#   Allow acesss after N seconds to user account after failed attempt.
#
#   NOTE: with ``pam::faillock`` enabled the tally is cleared in the *account*
#   phase, so a PAM client that only calls ``pam_authenticate()`` -- some
#   screen lockers -- never clears it, and sub-threshold failures accumulate
#   across successful unlocks until ``deny`` is reached. Setting this to
#   ``'never'`` makes that permanent until an administrator runs
#   ``faillock --user <name> --reset``.
#
# @param preserve_ac
#   Keep the original ``-ac`` files around for reference
#
# @param warn_if_unknown
#   If you make it to the ``other`` PAM configuration file, then provide a
#   warning that the login method was uncaught by other PAM stacks
#
# @param oath  Configures  to use pam_oath TOTP in the system-auth pam stack.
#   **EXPERIMENTAL**: Inherits from simp_options::oath, defaults to false if
#   not found.
#
#   * WARNING: pupmod-simp-oath is a dependency of this option. If this is set
#     to ``true`` without the oath module, you will be unable to log in locally!
#
# @param oath_window  Sets the TOTP window (Defined in RFC 6238 section 5.2)
#
# @param deny_if_unknown
#   If true, deny any access to an application that falls all the way through
#   the PAM stack to ``other``
#
# @param use_netgroups
#   Default: false
#   Set PAM up to use NIS netgroups.
#
#   * This also runs ``pam_access`` first in the ``account`` phase, for every
#     user and service. ``root``, system accounts and ``cron`` jobs, which
#     otherwise skip it there, then need a matching ``pam::access`` rule. See
#     ``pam::access`` for what that means for ``root`` over SSH
#
# @param use_openshift
#   Set PAM to work with OpenShift
#
# @param sssd
#   Set PAM to work with SSSD
#
# @param tty_audit_users
#   The users for which TTY auditing is enabled
#
#   * Set to an empty Array to not audit TTY actions for any user
#
# @param login_securetty
#   Whether ``/etc/pam.d/login`` restricts ``root`` to the ttys listed in
#   ``/etc/securetty``, using ``pam_securetty``
#
#   * ``undef`` (the default) leaves ``/etc/pam.d/login`` alone
#   * ``true`` adds ``pam_securetty.so noconsole`` as the first ``auth`` line.
#     It also creates an empty ``/etc/securetty`` if there is none, because
#     ``pam_securetty`` allows ``root`` everywhere when the file is missing
#   * ``false`` removes the ``pam_securetty`` lines and leaves
#     ``/etc/securetty`` alone
#   * WARNING: with an empty ``/etc/securetty``, ``root`` cannot log in on any
#     text or serial console. List the ttys to allow with
#     ``useradd::securetty_entries``, and make sure that there is another way
#     to administer the system first
#   * ``useradd::securetty_entries`` needs ``simp/useradd`` 4.0.0 or later.
#     Earlier versions ignore it; set ``useradd::securetty`` to an Array of
#     ttys instead
#   * Compilation fails if ``useradd::securetty`` contains ``ANY_SHELL``, which
#     removes ``/etc/securetty``
#   * Only ``login`` is covered: SSH, ``su``, ``sudo`` and graphical logins are
#     not affected
#
# @param enable_ssh_agent_auth
#   Install ``pam_ssh_agent_auth`` and enable it for ``sudo`` and ``sudo-i``
#   so users may authenticate using an SSH agent identity whose public key
#   matches one returned by ``ssh_agent_auth_authorized_keys_command``.
#
#   * The ``pam_ssh_agent_auth`` package comes from the OS repositories on
#     EL8 (BaseOS) and EL9 (AppStream).
#   * Ignored, with a warning, where ``ssh_agent_auth_supported`` is
#     ``false``. That is the default on EL10, which has no
#     ``pam_ssh_agent_auth`` package; EPEL 10 ships ``pam_ssh_user_auth``,
#     its successor, which this module does not manage.
#
# @param ssh_agent_auth_authorized_keys_command
#   Absolute path to the helper used by ``pam_ssh_agent_auth.so`` to look up
#   a user's authorized keys. Only used when ``enable_ssh_agent_auth`` is true.
#
# @param su_content_extra
#   User-specified content to be added to ``/etc/pam.d/su`` in addition to
#   the rest of the templated content
#
#   WARNING: the same ``requisite`` rule as ``auth_content_pre`` applies here.
#   ``/etc/pam.d/su`` ends with ``auth include system-auth``, so a
#   ``required`` module added above it reaches the faillock stack the same way
#   and makes a correct password record a tally against the *target* account.
#
# @param su_content
#   The content that should be used to fill ``/etc/pam.d/su`` instead of the
#   templated content
#
# @param other_content
#   The content that should be used to fill ``/etc/pam.d/other`` instead of the
#   templated content
#
# @param auth_sections
#   The PAM ``*-auth`` files to manage
#
#   * Set to an empty Array to not manage any sections
#
# @param cert_auth
#   If set, should choose either 'require' or 'try' to set 'require_cert_auth' or
#   'try_cert_auth' in the auth files
#
# @param inactive
#   If set, the number of days before a user can be inactive on a system
#   before their account becomes locked
#
# @param auth_content_pre
#   Content to prepend to the auth configs in addition to templated content
#
#   * Set to an empty Array to not prepend any default content
#
#   WARNING: prepended ``auth`` modules must use ``requisite``, not
#   ``required``. PAM will not honour the ``sufficient`` success on
#   ``pam_unix.so`` further down the stack once a ``required`` module has
#   already failed, so with ``pam::faillock`` enabled a user supplying the
#   *correct* password falls through to ``pam_faillock.so authfail`` and
#   records a lockout tally. ``deny`` such logins in a row lock the account,
#   root included when ``even_deny_root`` is true. ``requisite`` returns
#   immediately instead. This applies to the common prepends --
#   ``pam_time``, ``pam_access``, ``pam_listfile``.
#
# @param fingerprint_auth_content
#   The content that should be used to fill ``/etc/pam.d/fingerprint_auth``
#   instead of the templated content
#
# @param system_auth_content
#   The content that should be used to fill ``/etc/pam.d/system_auth`` instead
#   of the templated content
#
# @param password_auth_content
#   The content that should be used to fill ``/etc/pam.d/password_auth``
#   instead of the templated content
#
# @param smartcard_auth_content
#   The content that should be used to fill ``/etc/pam.d/smartcard_auth``
#   instead of the templated content
#
# @param enable
#   If you have included this module but want it to stop managing your
#   configuration files set this to ``false``
#
# @param enable_warning
#   Will issue a warning if this module is included but global catalyst
#   ``simp_options::pam`` is set to ``false``
#
# @param enable_separator
#   Enable a custom list separator.
#   **WARNING** this setting may break pam_access on some platforms.
#     Use with caution
#
# @param separator
#   Separator to use for user and origin lists
#
# @param disable_authconfig
#   Deprecated. authconfig only existed on platforms this module no longer
#   supports (EL7, Amazon Linux 2), so this no longer configures anything.
#
#   Together with `authconfig_present` it now only controls the transitional
#   cleanup in `pam::config` that removes the old authconfig shim from nodes
#   that previously opted in. Both parameters will be removed in the next
#   major release.
#
# @param use_authselect
#   Manage PAM through authselect rather than writing the ``*-auth`` files
#   directly into ``/etc/pam.d``
#
#   * With ``authselect_manage_profile`` true (the default), the module
#     creates the vendor profile ``authselect_profile_name``, writes its
#     ``*-auth`` files there, and selects it
#   * With ``authselect_manage_profile`` false, the module uses a profile that
#     already exists and leaves its PAM stack alone
#
# @param authselect_manage_profile
#   Whether to create and select the ``authselect_profile_name`` vendor
#   profile when ``use_authselect`` is true
#
#   * Set to false on a node that must keep an existing authselect profile,
#     such as a custom profile installed by an identity product. The module
#     then writes no ``*-auth`` files (``auth_sections`` is ignored) and
#     creates no profile. It still manages the files outside the profile's
#     stack: ``pwquality.conf``, ``sudo``, ``other``, and ``faillock.conf`` and
#     ``pwhistory.conf`` when ``manage_faillock_conf`` and
#     ``manage_pwhistory_conf`` are set
#   * The parameters that only set arguments on the ``*-auth`` lines
#     (``deny``, ``remember``, ``hash_algorithm``, and so on) have no effect in
#     that mode, and arguments on the profile's own PAM lines take precedence
#     over the ``*.conf`` files
#   * Which profile is selected is controlled by
#     ``authselect_profile_options``
#
# @param authselect_profile_name
#   The authselect profile to use
#
#   * With ``authselect_manage_profile`` true, the name of the vendor profile
#     to create and select
#   * With ``authselect_manage_profile`` false, the ID of the existing profile
#     to select, as shown by ``authselect current`` (for example
#     ``custom/vendorprofile``). It is only selected when
#     ``authselect_profile_options`` is set
#
# @param authselect_profile_options
#   The authselect features to enable on the selected profile, such as
#   ``with-faillock`` or ``with-mkhomedir``
#
#   * ``undef`` (the default) with ``authselect_manage_profile`` true: the
#     features come from the ``authselect::profile_options`` Hiera data, as
#     before
#   * ``undef`` with ``authselect_manage_profile`` false: the module leaves
#     the profile selection and its features alone and does not declare the
#     ``authselect`` class, which a site may then include itself
#   * An Array, ``[]`` included, with ``authselect_manage_profile`` false:
#     the module selects ``authselect_profile_name`` with exactly these
#     features, removing any others. List every feature the profile should
#     keep
#
# @param authselect_base_profile
#   The profile that the ``authselect_profile_name`` vendor profile is created
#   from
#
#   * Only used when ``use_authselect`` and ``authselect_manage_profile`` are
#     both true
#   * Has no effect once the profile exists
#   * The ``authselect`` module 1.x accepts only ``sssd``, ``winbind``,
#     ``nis`` or ``minimal``. 2.x accepts any profile ID, including
#     ``local`` on EL10 and ``custom/...`` profiles
#
# @param auth_basedir
#   The directory in which the ``*-auth`` files are created when
#   ``use_authselect`` is true
#
#   * Defaults to the ``authselect_profile_name`` vendor profile directory,
#     ``/usr/share/authselect/vendor/<authselect_profile_name>``
#
# @param package_ensure
#   Ensure setting for all packages installed by this module
#
# @param manage_faillock_conf
#   If true, the faillock parameters will be managed within /etc/security/faillock.conf
#   instead of inline in the auth files. This parameter will be ignored on el7 and earlier systems.
#
# @param faillock_log_dir
#   The directory where the user files with the failure records are kept.
#
# @param faillock_authfail_control
#   The PAM control to use on the ``pam_faillock.so authfail`` line of the auth
#   stack.
#
#   Defaults to ``[default=die]``, which is the arrangement documented in
#   ``pam_faillock(8)`` and aborts the stack the moment an authentication
#   fails.
#
#   Set this to ``required`` (or ``requisite``) if you need to pass the CIS
#   Benchmark rules that audit this line --- "Ensure active authselect profile
#   includes pam modules" (EL8/EL9 5.3.2.1, EL10 5.3.1.1) and "Ensure
#   pam_faillock module is enabled" (EL8/EL9 5.3.2.2, EL10 5.3.1.2) --- both of
#   which accept only ``required`` or ``requisite`` there. A failed
#   authentication then falls through to ``pam_deny.so`` rather than dying
#   immediately; nothing between the two lines is ``sufficient``, so the
#   outcome is the same either way.
#
#   Note that the benchmark's value checks on this line (``deny``,
#   ``unlock_time``, ``root_unlock_time``) also match only plain controls, so
#   they do not currently evaluate the default ``[default=die]`` line at all.
#   Switching to a plain control brings them into scope. The module defaults
#   (``deny=5``, ``unlock_time=900``, ``root_unlock_time=60``) all satisfy
#   them, but a site that has tuned those may newly fail a rule it was
#   previously passing by omission.
#
# @param faillock_audit
#   If true, log the user name into the system log if the user is not found.
#
# @param faillock_no_log_info
#   If true, don't log informative messages via syslog.
#
# @param faillock_local_users_only
#   If true, only track failed user authentications attempts for local users in
#   /etc/passwd and ignore centralized (AD, IdM, LDAP, etc.) users.
#
# @param faillock_nodelay
#   If true, don't enforce a delay after authentication failures.
#
# @param faillock_admin_group
#   If a group name is specified with this option, members of the group will be handled by
#   this module the same as the root account.
#
# @param cracklib_retry_supported
#   Whether the OS supports the 'retry' option in pwquality.conf
#   This is automatically set via Hiera based on OS version
#
# @param pwquality_enforce_for_root_supported
#   Whether the OS supports the 'enforce_for_root' option in pwquality.conf
#   This is automatically set via Hiera based on OS version
#
# @param pwquality_reject_username_supported
#   Whether the OS supports the 'reject_username' option in pwquality.conf
#   This is automatically set via Hiera based on OS version
#
# @param pwquality_dictcheck_supported
#   Whether the OS supports the 'dictcheck' option in pwquality.conf
#   This is automatically set via Hiera based on OS version
#
# @param faillock_conf_supported
#   Whether the OS supports /etc/security/faillock.conf
#   This is automatically set via Hiera based on OS version
#
# @param pwhistory_conf_supported
#   Whether the OS supports /etc/security/pwhistory.conf
#   This is automatically set via Hiera based on OS version
#
# @param ssh_agent_auth_supported
#   Whether the OS provides the ``pam_ssh_agent_auth`` package, so that
#   ``enable_ssh_agent_auth`` can take effect
#   This is automatically set via Hiera based on OS version; set it to
#   ``true`` where a package is available from another repository
#
# @param authconfig_present
#   Deprecated. authconfig only existed on platforms this module no longer
#   supports (EL7, Amazon Linux 2), so this no longer installs the shim.
#
#   Setting it `true` now only triggers the transitional cleanup in
#   `pam::config`, which removes `/usr/sbin/authconfig`,
#   `/usr/sbin/authconfig-tui`, and `/usr/local/sbin/simp_authconfig.sh` from
#   nodes that ran an earlier version with the shim enabled. Restore the real
#   tool with `dnf reinstall authconfig` if it is still wanted. This parameter
#   will be removed in the next major release.
#
# @author https://github.com/simp/pupmod-simp-pam/graphs/contributors
#
class pam (
  # Data in modules
  Pam::PasswordBackends           $password_check_backend,
  Optional[Stdlib::Absolutepath]  $locale_file               = undef,
  Integer[0]                      $cracklib_difok            = 4,
  Integer[0]                      $cracklib_maxrepeat        = 2,
  Integer[0]                      $cracklib_maxsequence      = 4,
  Integer[0]                      $cracklib_maxclassrepeat   = 3,
  Boolean                         $cracklib_gecoscheck       = true,
  Boolean                         $cracklib_enforce_for_root = true,
  Boolean                         $cracklib_reject_username  = true,
  Integer                         $cracklib_dcredit          = -1,
  Integer                         $cracklib_ucredit          = -1,
  Integer                         $cracklib_lcredit          = -1,
  Integer                         $cracklib_ocredit          = -1,
  Integer[0]                      $cracklib_minclass         = 3,
  Integer[0]                      $cracklib_minlen           = 15,
  Integer[0]                      $cracklib_retry            = 3,
  Boolean                         $cracklib_retry_in_auth_file = false,
  Optional[Array[String[1],1]]    $cracklib_badwords         = undef,
  Optional[StdLib::Absolutepath]  $cracklib_dictpath         = undef,
  Integer[0]                      $dictcheck                 = 1,
  Boolean                         $nullok                    = false,
  Boolean                         $rm_pwquality_conf_d       = true,
  Boolean                         $oath                      = simplib::lookup('simp_options::oath', { 'default_value' => false }),
  Integer[0]                      $oath_window               = 1,
  Simplib::Umask                  $homedir_umask             = '0077',
  Boolean                         $manage_pwhistory_conf     = false,
  Integer[0]                      $remember                  = 24,
  Integer[0]                      $remember_retry            = 1,
  StdLib::Absolutepath            $remember_file             = '/etc/security/opasswd',
  Boolean                         $remember_debug            = false,
  Boolean                         $remember_for_root         = true,
  Pam::HashAlgorithm              $hash_algorithm            = 'sha512',
  Integer[0]                      $rounds                    = 10000,
  Integer[0]                      $uid                       = simplib::lookup('simp_options::uid::min', { 'default_value' => pick(fact('login_defs.uid_min'), 1000) }),
  Boolean                         $preserve_ac               = false,
  Boolean                         $warn_if_unknown           = true,
  Boolean                         $deny_if_unknown           = true,
  Boolean                         $use_netgroups             = false,
  Boolean                         $use_openshift             = false,
  Boolean                         $sssd                      = simplib::lookup('simp_options::sssd', { 'default_value' => false }),
  Boolean                         $enable_separator          = true,
  String[0]                       $separator                 = ',',
  Array[String[0]]                $tty_audit_users           = ['root'],
  Optional[Boolean]               $login_securetty           = undef,
  Boolean                         $enable_ssh_agent_auth     = false,
  Stdlib::Absolutepath            $ssh_agent_auth_authorized_keys_command = '/usr/bin/sss_ssh_authorizedkeys',
  Pam::AuthSections               $auth_sections             = ['fingerprint', 'system', 'password', 'smartcard'],
  Optional[Enum['try','require']] $cert_auth                 = undef,
  Optional[Integer]               $inactive                  = undef,
  Optional[Array[String]]         $auth_content_pre          = undef,
  Optional[Array[String]]         $su_content_extra          = undef,
  Optional[String]                $su_content                = undef,
  Optional[String]                $other_content             = undef,
  Optional[String]                $fingerprint_auth_content  = undef,
  Optional[String]                $system_auth_content       = undef,
  Optional[String]                $password_auth_content     = undef,
  Optional[String]                $smartcard_auth_content    = undef,
  Optional[Stdlib::Absolutepath]  $auth_basedir              = undef,
  Boolean                         $enable                    = true,
  Boolean                         $enable_warning            = true,
  Boolean                         $disable_authconfig        = true,
  Boolean                         $use_authselect            = simplib::lookup('simp_options::authselect', { 'default_value' => false }),
  Boolean                         $authselect_manage_profile = true,
  String                          $authselect_profile_name   = 'simp',
  Optional[Array[String[1]]]      $authselect_profile_options = undef,
  String                          $authselect_base_profile   = 'sssd',
  Simplib::PackageEnsure          $package_ensure            = simplib::lookup('simp_options::package_ensure', { 'default_value' => 'present' }),
  Boolean                         $faillock                  = true,
  Boolean                         $manage_faillock_conf      = false,
  Integer[0]                      $deny                      = 5,
  Boolean                         $display_account_lock      = false,
  Pam::AccountUnlockTime          $unlock_time               = 900,
  Integer[0]                      $fail_interval             = 900,
  Boolean                         $even_deny_root            = true,
  Integer[0]                      $root_unlock_time          = 60,
  Optional[Stdlib::Absolutepath]  $faillock_log_dir          = undef,
  Pam::FaillockAuthfailControl            $faillock_authfail_control = '[default=die]',
  Boolean                         $faillock_audit            = true,
  Boolean                         $faillock_no_log_info      = false,
  Boolean                         $faillock_local_users_only = false,
  Boolean                         $faillock_nodelay          = false,
  Optional[String]                $faillock_admin_group      = undef,
  # OS capability flags - set via Hiera based on OS version
  Boolean                         $cracklib_retry_supported            = false,
  Boolean                         $pwquality_enforce_for_root_supported = false,
  Boolean                         $pwquality_reject_username_supported = false,
  Boolean                         $pwquality_dictcheck_supported       = false,
  Boolean                         $faillock_conf_supported             = false,
  Boolean                         $pwhistory_conf_supported            = false,
  Boolean                         $ssh_agent_auth_supported            = false,
  Boolean                         $authconfig_present                  = false
) {
  # The third parameter opts out of the `strict` setting so this can never abort
  # compilation: these parameters still drive the transitional shim cleanup in
  # pam::config, and failing the catalog would prevent the very cleanup this
  # deprecation is announcing.
  if $authconfig_present or !$disable_authconfig {
    deprecation(
      'pam::authconfig',
      "${module_name}: 'pam::authconfig_present' and 'pam::disable_authconfig' are deprecated and no longer configure authconfig. They now only drive the transitional shim cleanup in 'pam::config' and will be removed in the next major release.",
      false
    )
  }

  if simplib::lookup('simp_options::pam', { 'default_value' => true }) {
    if $enable {
      simplib::assert_metadata( $module_name )

      if $enable_ssh_agent_auth and !$ssh_agent_auth_supported {
        warning("${module_name}: 'pam::enable_ssh_agent_auth' is ignored because pam_ssh_agent_auth is not available on ${facts['os']['name']} ${facts['os']['release']['major']}. Set 'pam::ssh_agent_auth_supported' to true if a package is available.")
      }

      include 'pam::install'
      include 'pam::config'

      Class['pam::install']
      -> Class['pam::config']
    }
  }
  else {
    # The global catalyst was set to false but the module was included
    if $enable_warning {
      if simplib::lookup('simp_options::pam', { 'default_value' => true }) == false {
        warning('Module pupmod-simp-pam was included but global catalyst simp_options::pam is set to false. This could have unexpected effects.')
      }
    }
  }
}
