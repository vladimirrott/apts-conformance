Fixed

- The notification sink no longer closes an idle mail session that has delivered its message. A client that sent its next alert on that connection lost it, and the window still read as complete.
- The notification sink records a gap for a mail line that is neither a command it knows nor part of a message, such as `BDAT` or the text after a dot line that was not stuffed. Before, that text was dropped and the window read as complete.
- A look at a running notification sink no longer reads `silent` or `complete` while a connection, a message or a datagram waits unread in the kernel.
