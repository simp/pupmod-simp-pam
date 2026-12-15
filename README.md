[![License](https://img.shields.io/:license-apache-blue.svg)](http://www.apache.org/licenses/LICENSE-2.0.html)
[![CII Best Practices](https://bestpractices.coreinfrastructure.org/projects/73/badge)](https://bestpractices.coreinfrastructure.org/projects/73)
[![Puppet Forge](https://img.shields.io/puppetforge/v/simp/pam.svg)](https://forge.puppetlabs.com/simp/pam)
[![Puppet Forge Downloads](https://img.shields.io/puppetforge/dt/simp/pam.svg)](https://forge.puppetlabs.com/simp/pam)
[![Build Status](https://travis-ci.org/simp/pupmod-simp-pam.svg)](https://travis-ci.org/simp/pupmod-simp-pam)

#### Table of Contents

<!-- vim-markdown-toc GFM -->

* [Overview](#overview)
* [This is a SIMP module](#this-is-a-simp-module)
* [Module Description](#module-description)
* [Setup](#setup)
  * [Setup Requirements](#setup-requirements)
  * [What ``pam`` Affects](#what-pam-affects)
* [Usage](#usage)
  * [Basic Usage](#basic-usage)
  * [Restricting System Logins (pam_access)](#restricting-system-logins-pam_access)
    * [Managing System Access](#managing-system-access)
    * [Which Logins the Rules Apply To](#which-logins-the-rules-apply-to)
    * [Restricting ``root`` at the Console](#restricting-root-at-the-console)
  * [Restricting Resource Usage (pam_limits)](#restricting-resource-usage-pam_limits)
  * [Restricting ``su`` to the ``wheel`` Group](#restricting-su-to-the-wheel-group)
  * [Managing /etc/security/faillock.conf](#managing-etcsecurityfaillockconf)
    * [/etc/security/faillock.conf Example With All Parameters](#etcsecurityfaillockconf-hieradata-example-with-all-parameters)
  * [Managing /etc/security/pwhistory.conf](#managing-etcsecuritypwhistoryconf)
    * [/etc/security/pwhistory.conf Example With All Parameters](#etcsecuritypwhistoryconf-hieradata-example-with-all-parameters)
  * [Using authselect](#using-authselect)
    * [Using an existing authselect profile](#using-an-existing-authselect-profile)
* [Development](#development)
  * [Acceptance tests](#acceptance-tests)

<!-- vim-markdown-toc -->

## Overview

This module configures PAM in an authoritative, but flexible, manner.

See [REFERENCE.md](./REFERENCE.md) for API details.

## This is a SIMP module

This module is a component of the [System Integrity Management Platform](https://simp-project.com),
a compliance-management framework built on Puppet.

If you find any issues, they can be submitted to our [JIRA](https://simp-project.atlassian.net/).

This module is optimally designed for use within a larger SIMP ecosystem, but it can be used independently:
* When included within the SIMP ecosystem, security compliance settings will be
  managed from the Puppet server.
* If used independently, all SIMP-managed security subsystems will be disabled by
  default and must be explicitly opted into by administrators.  Please review
  [simp_options](https://github.com/simp/pupmod-simp-simp_options) for details.

## Module Description

This module provides a reasonably safe configuration of the main PAM stack
focused on common security and compliance settings. Care has been taken to
provide a significant set of switches and override mechanisms in order to
provide for user flexibility.

## Setup

### Setup Requirements

No special dependencies are required for core functionality of this module.

You will need to download the
[simp/oath](https://github.com/simp/pupmod-simp-simp_oath) if you want to use
the **EXPERIMENTAL** OATH (TOTP/HOTP) support.

### What ``pam`` Affects

The ``pam`` module modifies various settings in the ``/etc/pam.d/`` and
``/etc/security`` directories related to user logins via various authentication
methods.

## Usage

### Basic Usage

To set up PAM using a sane set of defaults, you can simply ``include`` the
class as follows:

```puppet
include 'pam'
```

This will set up PAM with the following capabilities:

* ``pwquality`` settings
* ``faillock`` support with auto-unlocking
* Password hash algorithm strengthening
* Password history management
* Automatic home directory creation
* User TTY auditing (only ``root`` by default)
* Overall default deny

### Restricting System Logins (pam_access)

To set up a 'default deny' policy for your system (local ``root`` logins are
always allowed):

```puppet
include 'pam::access'
```

#### Managing System Access

There are two methods for allowing users/groups into the system. The first is
to use the ``pam::access::rule`` defined type.

The parameters are named after their counterparts as defined in
``access.conf(5)``.

```puppet
pam::access::rule { 'Allow Security Group from Anywhere':
  users   => ['(security)'],
  origins => ['ALL']
}

pam::access::rule { 'Allow Alice from Home':
  users   => ['alice'],
  origins => ['alice.home.net']
}

pam::access::rule { 'Allow Bob from Local':
  users   => ['bob'],
  origins => ['LOCAL'],
  order   => 2000
}

pam::access::rule { 'Deny Bob from Remote':
  users      => ['bob'],
  origins    => ['ALL'],
  permission => '-',
  order      => 2001
}
```

The second method is to define the access list as a ``Hash`` directly in Hiera:

```yaml
---
pam::access::users:
  defaults:
    origins:
      - ALL
    permission: "+"
    "(security)":
    alice:
      origins:
        - 'alice.home.net'
    # Note, the hiera method is not as flexible so we needed to use the 'bob'
    # group so that we could properly restrict the 'bob' user.
    "(bob)":
      origins:
        - 'LOCAL'
      order: 2000
    'bob':
      permission: "-"
      order: 2001
```

#### Which Logins the Rules Apply To

``root`` and system accounts (UID below ``pam::uid``) are not checked against
the rules in the same way as other users. ``pam::use_netgroups`` changes this,
even on a system that has no netgroups:

| User | ``pam::use_netgroups: false`` (default) | ``pam::use_netgroups: true`` |
|---|---|---|
| ``root`` | Never checked. No rule has any effect, including a deny rule | Checked in the ``account`` phase. Allowed from ``LOCAL`` by the built-in ``allow_local_root`` rule; needs its own rule for SSH |
| System account | Checked in the ``session`` phase only. Needs a rule to log in, but not to use ``sudo``, which skips that phase | Checked in both phases |
| Other users | Checked in both phases | Checked in both phases |

With ``pam::use_netgroups: true``, allow ``root`` over SSH (which
``sshd`` must also permit) with:

```yaml
pam::access::users:
  root:
    origins:
      - ALL
```

#### Restricting ``root`` at the Console

``pam::access`` rules do not restrict ``root`` at the console by default. To
limit ``root`` to the ttys listed in ``/etc/securetty``, set
``pam::login_securetty``, and list the ttys with the ``simp/useradd`` module:

```yaml
pam::login_securetty: true
useradd::securetty_entries:
  tty1: {}
```

``useradd::securetty_entries`` only applies where the ``useradd`` class is
included, and needs ``simp/useradd`` 4.0.0 or later. Earlier versions ignore it
and list ``tty0`` to ``tty4`` by default, so set ``useradd::securetty`` there
instead, for example to ``['tty1']``.

``useradd::securetty: ['ANY_SHELL']`` removes ``/etc/securetty``, which allows
``root`` on every tty. Compilation fails if it is combined with
``pam::login_securetty: true``.

**WARNING:** if ``/etc/securetty`` lists no ttys, ``root`` cannot log in on any
text or serial console. The module creates an empty file if there is none. Make
sure that there is another way to administer the system first.

This adds ``pam_securetty`` to ``/etc/pam.d/login``, so it covers text and
serial console logins only. SSH, ``su``, ``sudo`` and graphical logins are not
affected. Set the parameter to ``false`` to remove the restriction; unsetting it
leaves ``/etc/pam.d/login`` as it is.

### Restricting Resource Usage (pam_limits)

To activate management of various PAM resource limits via
``/etc/security/limits.conf``:

```puppet
include 'pam::limits'
```

You can then use the module to restrict resource limits for logged in
accordance with the ``pam_limits(8)`` documentation.

```puppet
pam::limits::rule { 'Limit Number of Processes for all Users':
  domains => ['*'],
  type    => 'soft',
  item    => 'nproc',
  value   => 50
}
```

The second method is to define the rule list as a ``Hash`` directly in Hiera:

```yaml
---
pam::limits::rules:
  disable_core_for_all:
    domains:
      - '*'
    type: 'hard'
    item: 'core'
    value: 0
    order: 100
```

### Restricting ``su`` to the ``wheel`` Group

To restrict the use of ``su`` to the ``wheel`` group:

```puppet
include 'pam::wheel'
```

You can change the target group by updating the value of
``pam::wheel::wheel_group`` via Hiera.

### Managing /etc/security/faillock.conf

To manage faillock with ``/etc/security/faillock.conf`` set the following in hieradata:

```yaml
pam::manage_faillock_conf: true
```

A couple of things to note here are:

- This feature will only work on systems running EL 8 (or equivalent) and above.
- ``pam::faillock`` must still be true for faillock to work appropriately
- By default, /etc/security/faillock.conf will be empty except for a comment saying the file is managed by puppet. To set content in the file, the following parameters are available:

  - ``pam::faillock_log_dir``
  - ``pam::faillock_audit``
  - ``pam::display_account_lock``
  - ``pam::faillock_no_log_info``
  - ``pam::faillock_local_users_only``
  - ``pam::faillock_nodelay``
  - ``pam::deny``
  - ``pam::fail_interval``
  - ``pam::unlock_time``
  - ``pam::even_deny_root``
  - ``pam::root_unlock_time``
  - ``pam::faillock_admin_group``

#### /etc/security/faillock.conf Hieradata Example With All Parameters

```yaml
pam::faillock: true
pam::manage_faillock_conf: true
pam::faillock_log_dir: '/var/log/faillock'
pam::faillock_audit: true
pam::display_account_lock: true
pam::faillock_no_log_info: false
pam::faillock_local_users_only: false
pam::faillock_nodelay: false
pam::deny: 5
pam::fail_interval: 900
pam::unlock_time: 900
pam::even_deny_root: true
pam::root_unlock_time: 60
pam::faillock_admin_group: 'wheel'
```

### Managing /etc/security/pwhistory.conf

To manage pwhistory with ``/etc/security/pwhistory.conf`` set the following in hieradata:

```yaml
pam::manage_pwhistory_conf: true
```

A couple of things to note here are:

- This feature will only work on systems running EL 8 (or equivalent) and above.
- This feature replaced management of /etc/security/opasswd in the SIMP Useradd module as of version 7.0.0 and will conflict with any version of useradd older than 1.0.0.
  - The parameter to control where password history is set is ``pam::remember_file``

#### /etc/security/pwhistory.conf Hieradata Example With All Parameters

```yaml
pam::manage_pwhistory_conf: true
pam::remember: 32
pam::remember_retry: 3
pam::remember_file: '/etc/security/opasswd'
pam::remember_debug: true
pam::remember_for_root: true
```

### Using authselect

With ``pam::use_authselect`` set to ``true`` (it defaults to
``simp_options::authselect``), the module creates an authselect vendor profile
named by ``pam::authselect_profile_name`` (``simp`` by default) from
``pam::authselect_base_profile``, writes its ``*-auth`` files into that
profile, and selects it. The profile's features come from
``pam::authselect_profile_options`` if it is set, or from the
``authselect::profile_options`` Hiera data otherwise.

```yaml
pam::use_authselect: true
pam::authselect_profile_options:
  - with-mkhomedir
```

#### Using an existing authselect profile

A node may have to keep an authselect profile that it already uses, such as a
custom profile installed by an identity product. Set
``pam::authselect_manage_profile`` to ``false`` and the module leaves that
profile's PAM stack alone: it creates no profile and writes no ``*-auth`` files.
It still manages the files outside the stack, such as ``pwquality.conf``,
``/etc/pam.d/sudo`` and ``/etc/pam.d/other``.

```yaml
pam::use_authselect: true
pam::authselect_manage_profile: false
```

By default the module then doesn't select a profile or change its features
either. To have it enforce the selection, name the profile and list **every**
feature it should have. The module runs ``authselect select`` with exactly
those features, so any feature left out is turned off:

```yaml
pam::use_authselect: true
pam::authselect_manage_profile: false
pam::authselect_profile_name: 'custom/vendorprofile'
pam::authselect_profile_options:
  - with-faillock
  - with-mkhomedir
```

In this mode the settings carried on the ``*-auth`` lines come from the
profile, so parameters that only set arguments there (``pam::hash_algorithm``,
``pam::remember`` when ``pam::manage_pwhistory_conf`` is ``false``, and so on)
have no effect. Faillock and password history settings still take effect
through ``/etc/security/faillock.conf`` and ``/etc/security/pwhistory.conf``
when ``pam::manage_faillock_conf`` and ``pam::manage_pwhistory_conf`` are
``true``. An argument set on one of the profile's own PAM lines overrides the
same setting in those files.

Anything that relies on a module being in the ``*-auth`` stack also depends on
the profile. For example, ``pam::access`` rules in ``/etc/security/access.conf``
are only enforced if the profile loads ``pam_access`` (the ``with-pamaccess``
feature of the stock profiles), and ``pam::oath`` has no effect.

## Development

Please read our [Contribution Guide](https://simp.readthedocs.io/en/stable/contributors_guide/Contribution_Procedure.html)

### Acceptance tests

This module includes [Beaker](https://github.com/puppetlabs/beaker) acceptance
tests using the SIMP [Beaker Helpers](https://github.com/simp/rubygem-simp-beaker-helpers).
By default the tests use [Vagrant](https://www.vagrantup.com/) with
[VirtualBox](https://www.virtualbox.org) as a back-end; Vagrant and VirtualBox
must both be installed to run these tests without modification. To execute the
tests run the following:

```shell
bundle exec rake beaker:suites
```

Some environment variables may be useful:

```shell
BEAKER_debug=true
BEAKER_provision=no
BEAKER_destroy=no
BEAKER_use_fixtures_dir_for_modules=yes
BEAKER_fips=yes
```

* `BEAKER_debug`: show the commands being run on the STU and their output.
* `BEAKER_destroy=no`: prevent the machine destruction after the tests finish so you can inspect the state.
* `BEAKER_provision=no`: prevent the machine from being recreated. This can save a lot of time while you're writing the tests.
* `BEAKER_use_fixtures_dir_for_modules=yes`: cause all module dependencies to be loaded from the `spec/fixtures/modules` directory, based on the contents of `.fixtures.yml`.  The contents of this directory are usually populated by `bundle exec rake spec_prep`.  This can be used to run acceptance tests to run on isolated networks.
* `BEAKER_fips=yes`: enable FIPS-mode on the virtual instances. This can
  take a very long time, because it must enable FIPS in the kernel
  command-line, rebuild the initramfs, then reboot.

Please refer to the [SIMP Beaker Helpers documentation](https://github.com/simp/rubygem-simp-beaker-helpers/blob/master/README.md)
for more information.
