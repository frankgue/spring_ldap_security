package com.gkfcsolution.spring_security_using_ldap.api.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Created on 2025 at 21:23
 * File: null.java
 * Project: spring_security_using_ldap
 *
 * @author Frank GUEKENG
 * @date 19/09/2025
 * @time 21:23
 */
@RestController
@RequestMapping("/rest")
public class ApplicationController {
    @GetMapping("/secure")
    public String secureMethod(){
        return "Secure Rest EndPoint";
    }
}
