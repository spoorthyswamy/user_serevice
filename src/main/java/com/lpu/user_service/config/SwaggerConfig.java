package com.lpu.user_service.config;

import io.swagger.v3.oas.models.*;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.*;
import io.swagger.v3.oas.models.servers.Server;
import org.springframework.context.annotation.*;
import java.util.List;

@Configuration
public class SwaggerConfig {
	@Bean
	public OpenAPI customOpenAPI() {
		SecurityScheme s = new SecurityScheme().name("bearerAuth").type(SecurityScheme.Type.HTTP).scheme("bearer")
				.bearerFormat("JWT").description("Paste JWT token from /api/auth/login");
		return new OpenAPI().servers(List.of(new Server().url("/").description("This server")))
				.info(new Info().title("OmniCharge — User Service API")
						.description("Handles user registration, admin registration, login and JWT auth.")
						.version("1.0"))
				.addSecurityItem(new SecurityRequirement().addList("bearerAuth"))
				.components(new Components().addSecuritySchemes("bearerAuth", s));
	}
}