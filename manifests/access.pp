# @summary Set up ``/etc/security/access.conf`` with a default to allow root to login locally.
#
# Use ``pam::access::rule`` to manage ``access.conf`` entries and remember
# that **order matters** (first match wins)!
#
# Not every login is checked against these rules. With the ``*-auth`` files that
# this module writes:
#
# * ``root`` skips ``pam_access`` in both the ``account`` and ``session``
#   phases, so no rule applies to ``root``, not even a deny rule
# * System accounts (UID below ``pam::uid``) skip it in the ``account`` phase
#   but not in the ``session`` phase. They need a rule to log in, but not for
#   services that only use the ``account`` phase, such as ``sudo``
# * With ``pam::use_netgroups`` set to ``true``, ``pam_access`` runs first in the
#   ``account`` phase for everyone. ``root`` is then only allowed from
#   ``LOCAL``, by the ``allow_local_root`` rule, and needs its own rule to log in
#   over SSH while ``default_deny`` is ``true``
#
# To restrict ``root`` at the console, use ``pam::login_securetty``.
#
# @param default_deny
#   Add a "default deny" rule as the last match of the rule set
#
# @param users
#   A hash that can be used to create several pam::access::rule resources set in Hiera.
#   Each member of the hash will be a resource (this example is from hiera):
#
#     pam::access::users:
#       defaults:
#         origins:
#           - ALL
#         permission: '+'
#       vagrant:
#       '(simp)':
#       test:
#         origins:
#           - 192.168.0.1/24
#       baddude:
#         permission: '-'
#
# @param access_file_mode
#   File mode for /etc/security/access.conf
#
# @see access.conf(5)
#
# @author https://github.com/simp/pupmod-simp-pam/graphs/contributors
#
class pam::access (
  Boolean          $default_deny     = true,
  Optional[Hash]   $users            = undef,
  Stdlib::Filemode $access_file_mode = '0644',
) {
  if $default_deny {
    include 'pam::access::default_deny'
  }

  concat { '/etc/security/access.conf':
    owner          => 'root',
    group          => 'root',
    mode           => $access_file_mode,
    ensure_newline => true,
    warn           => true,
  }

  # Allow root locally by default.
  pam::access::rule { 'allow_local_root':
    permission => '+',
    users      => ['root'],
    origins    => ['LOCAL'],
    order      => 1,
  }

  if $users {
    # extract defaults and remove that hash from iteration
    if $users['defaults'].is_a(Hash) {
      $defaults  = $users['defaults']
      $raw_users = $users - 'defaults'
    }
    else {
      $defaults  = {}
      $raw_users = $users
    }

    $raw_users.each |$pam_user, $options| {
      if $options.is_a(Hash) {
        $args = { 'users' => [$pam_user] } + $options
      }
      else {
        $args = { 'users' => [$pam_user] }
      }

      pam::access::rule {
        default:   * => $defaults;
        "rule_${pam_user}": * => $args;
      }
    }
  }
}
