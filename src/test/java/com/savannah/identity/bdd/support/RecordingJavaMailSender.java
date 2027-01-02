package com.savannah.identity.bdd.support;
import jakarta.mail.internet.MimeMessage;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSenderImpl;
public class RecordingJavaMailSender extends JavaMailSenderImpl {
    private final Runnable dispatch;

    public RecordingJavaMailSender(Runnable dispatch) {
        this.dispatch = dispatch;
    }

    private final List<SimpleMailMessage> messages=new CopyOnWriteArrayList<>();
    private final List<SimpleMailMessage> history=new CopyOnWriteArrayList<>();
    private final AtomicBoolean failNext=new AtomicBoolean(false);
    @Override public void send(SimpleMailMessage message) {
        if(failNext.compareAndSet(true,false)) throw new MailSendException("Simulated SMTP outage");
        SimpleMailMessage copy=new SimpleMailMessage(message);
        messages.add(copy);
        history.add(new SimpleMailMessage(message));
    }
    @Override public void send(SimpleMailMessage[] batch) { for(SimpleMailMessage message:batch) send(message);
    }
    @Override public void send(MimeMessage message) {
        if(failNext.compareAndSet(true,false)) throw new MailSendException("Simulated SMTP outage");
        throw new UnsupportedOperationException("BDD mail recorder accepts SimpleMailMessage only");
    }
    @Override public void send(MimeMessage[] batch) { for(MimeMessage message:batch) send(message);
    }
    public void failNextSend() {
        dispatch.run();
        messages.clear();
     failNext.set(true);
    }
    public void clear() {
        dispatch.run();
        messages.clear();
     failNext.set(false);
    }
    public void resetAll() { messages.clear(); history.clear(); failNext.set(false); }
    public boolean activationEmailSent() {
        dispatch.run(); return !messages.isEmpty();
    }
    public int messageCount() {
        dispatch.run(); return messages.size();
    }
    public boolean sentTo(String recipient) {
        dispatch.run();
        return history.stream().anyMatch(message -> java.util.Arrays.asList(message.getTo()).contains(recipient));
    }
    public SimpleMailMessage latestMessage() {
        dispatch.run();
        if(messages.isEmpty()) throw new IllegalStateException("No activation email has been captured");
        return messages.get(messages.size()-1);
    }
    public SimpleMailMessage latestMessageTo(String recipient) {
        dispatch.run();
        return history.stream().filter(message -> java.util.Arrays.asList(message.getTo()).contains(recipient))
                .reduce((first, second) -> second).map(SimpleMailMessage::new)
                .orElseThrow(() -> new IllegalStateException("No message was captured for " + recipient));
    }
}
