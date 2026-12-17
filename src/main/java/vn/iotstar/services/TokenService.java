package vn.iotstar.services;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.JwtTokenException;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.repository.TokenRepository;
import vn.iotstar.repository.UserRepository;

import java.util.Date;
import java.util.List;

@Service
public class TokenService {

    private final TokenRepository tokenRepository;
    private final UserRepository userRepository;
    private final JwtService jwtService;

    public TokenService(TokenRepository tokenRepository, UserRepository userRepository, JwtService jwtService) {
        this.tokenRepository = tokenRepository;
        this.userRepository = userRepository;
        this.jwtService = jwtService;
    }

    @Transactional
    public LoginResponse issueTokens(User user) {
        String accessToken = jwtService.generateToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);

        Token tokenEntity = new Token();
        tokenEntity.setUser(user);
        tokenEntity.setToken(accessToken);
        tokenEntity.setRefreshToken(refreshToken);
        tokenEntity.setTokenType("BEARER");
        tokenEntity.setRevoked(false);
        tokenEntity.setExpired(false);
        tokenEntity.setExpiresAt(jwtService.extractExpiration(accessToken));
        tokenEntity.setRefreshExpiresAt(jwtService.extractExpiration(refreshToken));

        tokenRepository.save(tokenEntity);
        return new LoginResponse(accessToken, refreshToken, jwtService.getExpirationTime());
    }

    public boolean isAccessTokenValidInDb(String accessToken) {
        return tokenRepository.findByToken(accessToken)
                .map(t -> !t.isRevoked() && !t.isExpired() && t.getExpiresAt().after(new Date()))
                .orElse(false);
    }

    @Transactional
    public LoginResponse refreshToken(String refreshToken) {
        if (refreshToken == null || refreshToken.isBlank()) {
            throw new JwtTokenException("Refresh token must not be empty");
        }

        Token storedToken = tokenRepository.findByRefreshToken(refreshToken)
                .orElseThrow(() -> new JwtTokenException("Refresh token does not exist in database"));

        if (storedToken.isRevoked() || storedToken.isExpired()) {
            throw new JwtTokenException("Refresh token has been revoked or expired");
        }

        if (storedToken.getRefreshExpiresAt().before(new Date())) {
            storedToken.setExpired(true);
            tokenRepository.save(storedToken);
            throw new JwtTokenException("Refresh token has expired");
        }

        // Verify Nimbus signature & expiry
        String email = jwtService.extractUsername(refreshToken);
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new JwtTokenException("User not found for refresh token"));

        // Rotate: revoke old pair and issue new pair
        storedToken.setRevoked(true);
        storedToken.setExpired(true);
        tokenRepository.save(storedToken);

        return issueTokens(user);
    }

    @Transactional
    public void revokeToken(String tokenValue) {
        if (tokenValue == null || tokenValue.isBlank()) {
            throw new JwtTokenException("Token to revoke must not be empty");
        }

        Token storedToken = tokenRepository.findByToken(tokenValue)
                .or(() -> tokenRepository.findByRefreshToken(tokenValue))
                .orElseThrow(() -> new JwtTokenException("Token not found in database"));

        storedToken.setRevoked(true);
        storedToken.setExpired(true);
        tokenRepository.save(storedToken);
    }

    @Transactional
    public int revokeAllUserTokens(User user) {
        List<Token> validTokens = tokenRepository.findAllByUserIdAndRevokedFalseAndExpiredFalse(user.getId());
        if (validTokens.isEmpty()) {
            return 0;
        }
        for (Token t : validTokens) {
            t.setRevoked(true);
            t.setExpired(true);
        }
        tokenRepository.saveAll(validTokens);
        return validTokens.size();
    }

    public List<Token> getUserTokens(User user) {
        return tokenRepository.findAllByUserIdOrderByCreatedAtDesc(user.getId());
    }
}
