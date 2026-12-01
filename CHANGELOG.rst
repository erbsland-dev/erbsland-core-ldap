**********
Change Log
**********

1.0.0
=====

First public release of the LDAPv3 client for Erbsland Core.

* Open an event-driven session to Active Directory or a standard LDAP server over verified LDAPS or plain TCP.
  Use anonymous access or LDAP simple bind.
* Read one entry by distinguished name, or search a base, its children, or its subtree with an LDAP filter.
  Submit concurrent reads on one session and retain entries already received if a request fails.
* Access immutable results as objects, attributes and values. Read the original bytes or interpret a value as
  text, an integer or a boolean.
* Run the development query tool to issue reads from the command line and write results in LDIF.
