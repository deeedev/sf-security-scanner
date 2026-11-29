trigger SFSEC_Account_Handler on Account (before insert, before update) {
    if (Trigger.isBefore && Trigger.isInsert) {
        SFSEC_Handler.run(Trigger.new);
    }
}
