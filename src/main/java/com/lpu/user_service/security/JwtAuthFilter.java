package com.lpu.user_service.security;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.*;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;
import java.util.List;

@Slf4j
@Component
public class JwtAuthFilter extends OncePerRequestFilter {
	@Autowired
	private JwtUtil jwtUtil;
	@Autowired
	@Lazy
	private UserDetailsServiceImpl userDetailsService;

	@Override
	protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
			throws ServletException, IOException {
		String authHeader = req.getHeader("Authorization");
		if (authHeader != null && authHeader.startsWith("Bearer ")) {
			String token = authHeader.substring(7);
			try {
				String email = jwtUtil.extractUsername(token);
				if (email != null && SecurityContextHolder.getContext().getAuthentication() == null) {
					UserDetails ud = userDetailsService.loadUserByUsername(email);
					if (jwtUtil.isTokenValid(token, ud)) {
						String role = jwtUtil.extractRole(token);
						var auth = new UsernamePasswordAuthenticationToken(ud, null,
								List.of(new SimpleGrantedAuthority(role)));
						auth.setDetails(new WebAuthenticationDetailsSource().buildDetails(req));
						SecurityContextHolder.getContext().setAuthentication(auth);
					}
				}
			} catch (Exception e) {
				log.error("JWT validation failed: {}", e.getMessage());
			}
		}
		chain.doFilter(req, res);
	}
}
