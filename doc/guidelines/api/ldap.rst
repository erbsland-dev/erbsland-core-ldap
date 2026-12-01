*******************
LDAP API Guidelines
*******************

Primary Types
=============

.. code-block:: text

    ConnectionOptions       // endpoint, transport, TLS profile, and authentication
    ConnectionOptionsParser // validated ELCL connection settings
    Path                    // distinguished name, including the root DSE
    Filter                  // parsed filter or literal assertion builder
    SearchOptions           // base, scope, filter, selected attributes, and limits
    GetOptions              // entry path and selected attributes
    Session                 // one connection on a Core event loop
    Request                 // one prepared read
    ReadResult              // immutable entries and continuation references
    Object                  // immutable entry and local attribute lookup
    Attribute               // attribute presence and values
    Value                   // exact bytes and explicit typed interpretation
    Error                   // asynchronous failure details
