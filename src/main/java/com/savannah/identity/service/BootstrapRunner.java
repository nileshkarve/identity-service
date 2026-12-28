package com.savannah.identity.service;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
@Component @Order(10)
public class BootstrapRunner implements ApplicationRunner {
    private final RoleService roles;
     private final ApplicationService applications;
    private final UserService users;
    public BootstrapRunner(RoleService roles,ApplicationService applications,UserService users) { this.roles=roles;
     this.applications=applications;
     this.users=users;
    }
    @Override public void run(ApplicationArguments args) { roles.seedFixedRoles();
     applications.seedConsole();
     applications.seedConsoleClient();
     users.bootstrapInitialAdmin();
    }
}
