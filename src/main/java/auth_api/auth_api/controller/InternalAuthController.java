package auth_api.auth_api.controller;

import auth_api.auth_api.dto.request.ValidateTokenRequest;
import auth_api.auth_api.dto.response.ValidateTokenResponse;
import auth_api.auth_api.service.AuthService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth/internal")
@RequiredArgsConstructor
public class InternalAuthController {

    private final AuthService authService;

    @PostMapping("/validate")
    public ResponseEntity<ValidateTokenResponse> validateToken(@RequestBody ValidateTokenRequest request) {
        return ResponseEntity.ok(authService.validateToken(request));
    }

    @GetMapping("/user/{token}")
    public ResponseEntity<ValidateTokenResponse> getUserFromToken(@PathVariable String token) {
        ValidateTokenRequest request = new ValidateTokenRequest();
        request.setToken(token);
        return ResponseEntity.ok(authService.validateToken(request));
    }
}
