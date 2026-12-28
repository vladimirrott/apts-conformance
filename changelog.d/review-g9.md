Fixed

- The notification sink no longer closes an idle mail session that has delivered its message. A client that sent its next alert on that connection lost it, and the window still read as complete.
