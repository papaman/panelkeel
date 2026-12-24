# Runs before delivery for mailboxes of accounts that keep spam in a folder.
# Exim removes these headers from incoming mail and writes its own.
require ["fileinto", "mailbox"];
if header :matches "X-Spam-Status" "Yes*" {
    fileinto :create "INBOX.spam";
    stop;
}
