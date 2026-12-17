package vn.iotstar.controllers;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.User;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.models.RevokeTokenRequest;
import vn.iotstar.services.AuthenticationService;
import vn.iotstar.services.TokenService;

import java.util.List;
import java.util.Map;

@RequestMapping("/auth")
@RestController
public class AuthenticationController {

    private final AuthenticationService authenticationService;
    private final TokenService tokenService;

    public AuthenticationController(AuthenticationService authenticationService, TokenService tokenService) {
        this.authenticationService = authenticationService;
        this.tokenService = tokenService;
    }

    @PostMapping("/signup")
    public ResponseEntity<User> register(@RequestBody RegisterUserModel registerUser) {
        User registeredUser = authenticationService.signup(registerUser);
        return ResponseEntity.ok(registeredUser);
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> authenticate(@RequestBody LoginUserModel loginUser) {
        User authenticatedUser = authenticationService.authenticate(loginUser);
        LoginResponse loginResponse = tokenService.issueTokens(authenticatedUser);
        return ResponseEntity.ok(loginResponse);
    }

    @PostMapping("/refresh")
    public ResponseEntity<LoginResponse> refresh(@RequestBody RefreshTokenRequest request) {
        LoginResponse response = tokenService.refreshToken(request.getRefreshToken());
        return ResponseEntity.ok(response);
    }

    @PostMapping({"/revoke", "/logout"})
    public ResponseEntity<Map<String, Object>> revoke(
            @RequestBody(required = false) RevokeTokenRequest request,
            HttpServletRequest httpRequest
    ) {
        String tokenToRevoke = null;
        if (request != null) {
            if (request.getToken() != null && !request.getToken().isBlank()) {
                tokenToRevoke = request.getToken();
            } else if (request.getRefreshToken() != null && !request.getRefreshToken().isBlank()) {
                tokenToRevoke = request.getRefreshToken();
            }
        }
        if (tokenToRevoke == null) {
            String authHeader = httpRequest.getHeader("Authorization");
            if (authHeader != null && authHeader.startsWith("Bearer ")) {
                tokenToRevoke = authHeader.substring(7);
            }
        }
        tokenService.revokeToken(tokenToRevoke);
        return ResponseEntity.ok(Map.of("message", "Token revoked successfully", "revoked", true));
    }

    @PostMapping("/revoke-all")
    public ResponseEntity<Map<String, Object>> revokeAll() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        User currentUser = (User) authentication.getPrincipal();
        int count = tokenService.revokeAllUserTokens(currentUser);
        return ResponseEntity.ok(Map.of("message", "All user tokens revoked", "revokedCount", count));
    }

    @GetMapping("/tokens")
    public ResponseEntity<List<Token>> getUserTokens() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        User currentUser = (User) authentication.getPrincipal();
        return ResponseEntity.ok(tokenService.getUserTokens(currentUser));
    }
}
