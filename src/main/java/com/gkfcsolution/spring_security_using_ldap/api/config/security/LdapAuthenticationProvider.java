package com.gkfcsolution.spring_security_using_ldap.api.config.security;

import com.unboundid.ldap.sdk.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * Created on 2025 at 21:41
 * File: null.java
 * Project: spring_security_using_ldap
 *
 * @author Frank GUEKENG
 * @date 19/09/2025
 * @time 21:41
 */
@Component
public class LdapAuthenticationProvider implements AuthenticationProvider {

    @Value("${ldap.host}") private String ldapHost;
    @Value("${ldap.port}") private int ldapPort;
    @Value("${ldap.bind.dn}") private String bindDN;
    @Value("${ldap.bind.password}") private String bindPassword;
    @Value("${ldap.base.dn}") private String baseDN;
    @Value("${ldap.groups.dn}") private String groupsDN ;

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        String username = authentication.getName();
        String password = authentication.getCredentials().toString();

        try (LDAPConnection connection = new LDAPConnection(ldapHost, ldapPort, bindDN, bindPassword)) {
            // Cherche l'utilisateur
            Filter userFilter = Filter.createEqualityFilter("uid", username);
            SearchResult userResult = connection.search(baseDN, SearchScope.SUB, userFilter);

            if (userResult.getEntryCount() != 1) {
                throw new BadCredentialsException("Utilisateur non trouvé");
            }

            String userDN = userResult.getSearchEntries().getFirst().getDN();

            // Essaie de bind avec le mot de passe de l'utilisateur
            try (LDAPConnection userConn = new LDAPConnection(ldapHost, ldapPort, userDN, password)) {

                // Récupérer les groupes de l'utilisateur
                Filter groupFilter = Filter.createEqualityFilter("uniqueMember", userDN);
                SearchResult groupResult = connection.search(groupsDN, SearchScope.SUB, groupFilter);

                List<SimpleGrantedAuthority> authorities = groupResult.getSearchEntries().stream()
                        .map(entry -> "ROLE_" + entry.getAttributeValue("cn")) // cn du groupe -> ROLE_CN
                        .map(SimpleGrantedAuthority::new)
                        .toList();

                return new UsernamePasswordAuthenticationToken(username, password, authorities);
            }

        } catch (LDAPException e) {
            throw new BadCredentialsException("Erreur LDAP : " + e.getMessage(), e);
        }
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return authentication.equals(UsernamePasswordAuthenticationToken.class);
    }
}
