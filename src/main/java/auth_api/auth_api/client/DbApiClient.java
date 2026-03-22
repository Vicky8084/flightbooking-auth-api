package auth_api.auth_api.client;

import auth_api.auth_api.dto.response.UserResponse;
import auth_api.auth_api.dto.response.UserWithPassword;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@FeignClient(name = "db-api", url = "${db.api.url}")
public interface DbApiClient {

    // ========== USER ENDPOINTS ==========

    @PostMapping("/users")
    Map<String, Object> createUser(@RequestBody Map<String, Object> user);

    @GetMapping("/users/email/{email}")
    UserResponse getUserByEmail(@PathVariable("email") String email);

    @GetMapping("/users/email/{email}/with-password")
    UserWithPassword getUserWithPasswordByEmail(@PathVariable("email") String email);

    @GetMapping("/users/{id}")
    UserResponse getUserById(@PathVariable("id") Long id);

    @PutMapping("/users/{userId}/password")
    Void updatePassword(@PathVariable("userId") Long userId, @RequestParam("password") String password);

    // ========== AIRLINE ENDPOINTS ==========

    @PostMapping("/airlines")
    Map<String, Object> createAirline(@RequestBody Map<String, Object> airline);
}