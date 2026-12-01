******************
Erbsland Core LDAP
******************

Erbsland LDAP is an asynchronous LDAPv3 client for Erbsland Core. It opens TCP or verified TLS connections,
supports anonymous access and simple bind, and reads immutable directory snapshots. The client supports Active
Directory and standard LDAP servers.

Start with :doc:`usage` to add the extension to a CMake project and read a directory entry.
To query a server from the command line, see :doc:`query-tool`.

.. toctree::
    :maxdepth: 2

    usage
    query-tool
    reference/index
    guidelines/api/ldap
    changelog
