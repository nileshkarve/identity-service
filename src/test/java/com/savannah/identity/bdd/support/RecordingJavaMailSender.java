package com.savannah.identity.bdd.support;
import jakarta.mail.internet.MimeMessage;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSenderImpl;
public class RecordingJavaMailSender extends JavaMailSenderImpl {
    private final List<SimpleMailMessage> messages=new CopyOnWriteArrayList<>();
    private final AtomicBoolean failNext=new AtomicBoolean(false);
    @Override public void send(SimpleMailMessage message) {
        if(failNext.compareAndSet(true,false)) throw new MailSendException("Simulated SMTP outage");
        messages.add(new SimpleMailMessage(message));
    }
    @Override public void send(SimpleMailMessage[] batch) { for(SimpleMailMessage message:batch) send(message); }
    @Override public void send(MimeMessage message) {
        if(failNext.compareAndSet(true,false)) throw new MailSendException("Simulated SMTP outage");
        throw new UnsupportedOperationException("BDD mail recorder accepts SimpleMailMessage only");
    }
    @Override public void send(MimeMessage[] batch) { for(MimeMessage message:batch) send(message); }
    public void failNextSend() { messages.clear(); failNext.set(true); }
    public void clear() { messages.clear(); failNext.set(false); }
    public boolean activationEmailSent() { return !messages.isEmpty(); }
    public int messageCount() { return messages.size(); }
    public SimpleMailMessage latestMessage() {
        if(messages.isEmpty()) throw new IllegalStateException("No activation email has been captured");
        return messages.get(messages.size()-1);
    }
}