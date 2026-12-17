function showFeedback(targetId, message, isError) {
    var box = $('#' + targetId);
    box.removeClass('d-none alert-success alert-danger alert');
    box.addClass('alert ' + (isError ? 'alert-danger' : 'alert-success'));
    box.text(message);
}

function loadProfileAndTokens() {
    if (!localStorage.token) {
        $('#profile').text('Not logged in');
        showFeedback('feedback', 'No JWT token found in localStorage. Please login first.', true);
        return;
    }

    $.ajax({
        type: 'GET',
        url: '/users/me',
        dataType: 'json',
        contentType: 'application/json; charset=utf-8',
        beforeSend: function (xhr) {
            xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
        },
        success: function (data) {
            $('#profile').text(data.fullName || '');
            $('#userEmail').text(data.email || '');
            if (data.images && data.images.trim() !== '') {
                $('#images').attr('src', data.images).removeClass('d-none');
            } else {
                $('#images').addClass('d-none');
            }
            loadUserTokens();
        },
        error: function (e) {
            var msg = 'Sorry, you are not logged in or your token was revoked/expired.';
            if (e && e.responseJSON && e.responseJSON.detail) {
                msg = e.responseJSON.detail;
            }
            $('#profile').text('Unauthorized');
            showFeedback('feedback', msg, true);
        }
    });
}

function loadUserTokens() {
    if (!localStorage.token) {
        return;
    }
    $.ajax({
        type: 'GET',
        url: '/auth/tokens',
        dataType: 'json',
        beforeSend: function (xhr) {
            xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
        },
        success: function (tokens) {
            var tbody = $('#tokenTableBody');
            tbody.empty();
            $.each(tokens, function (_, item) {
                var tr = $('<tr></tr>');
                var preview = item.token ? (item.token.substring(0, 28) + '...') : '';
                tr.append($('<td></td>').text(item.id));
                tr.append($('<td><code></code></td>').find('code').text(preview).end());
                tr.append($('<td></td>').text(String(item.revoked)));
                tr.append($('<td></td>').text(String(item.expired)));
                tr.append($('<td></td>').text(item.expiresAt ? new Date(item.expiresAt).toLocaleString() : ''));

                var actionTd = $('<td></td>');
                if (!item.revoked && !item.expired) {
                    var btn = $('<button type="button" class="btn btn-sm btn-danger">Revoke</button>');
                    btn.click(function () {
                        revokeSpecificToken(item.token);
                    });
                    actionTd.append(btn);
                } else {
                    actionTd.append($('<span class="badge bg-secondary">Inactive</span>'));
                }
                tr.append(actionTd);
                tbody.append(tr);
            });
        }
    });
}

function revokeSpecificToken(tokenValue) {
    $.ajax({
        type: 'POST',
        url: '/auth/revoke',
        dataType: 'json',
        contentType: 'application/json; charset=utf-8',
        data: JSON.stringify({ token: tokenValue }),
        success: function () {
            if (tokenValue === localStorage.token) {
                localStorage.clear();
                window.location.href = '/login';
            } else {
                showFeedback('feedback', 'Token revoked in database.', false);
                loadUserTokens();
            }
        },
        error: function () {
            showFeedback('feedback', 'Failed to revoke token.', true);
        }
    });
}

$(document).ready(function () {
    if ($('#profile').length > 0) {
        loadProfileAndTokens();
    }

    $('#logout').click(function () {
        if (localStorage.token) {
            $.ajax({
                type: 'POST',
                url: '/auth/logout',
                beforeSend: function (xhr) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                },
                complete: function () {
                    localStorage.clear();
                    window.location.href = '/login';
                }
            });
        } else {
            localStorage.clear();
            window.location.href = '/login';
        }
    });

    $('#Login').click(function () {
        var email = document.getElementById('email').value;
        var password = document.getElementById('password').value;
        var basicInfo = JSON.stringify({
            email: email,
            password: password
        });
        $.ajax({
            type: 'POST',
            url: '/auth/login',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: basicInfo,
            success: function (data) {
                localStorage.token = data.token;
                localStorage.refreshToken = data.refreshToken || '';
                window.location.href = '/user/profile';
            },
            error: function (e) {
                var msg = 'Login Failed';
                if (e && e.responseJSON && e.responseJSON.description) {
                    msg = e.responseJSON.description;
                }
                showFeedback('authMessage', msg, true);
            }
        });
    });

    $('#Signup').click(function () {
        var fullName = document.getElementById('signupFullName').value;
        var email = document.getElementById('signupEmail').value;
        var password = document.getElementById('signupPassword').value;
        var images = document.getElementById('signupImages').value;
        $.ajax({
            type: 'POST',
            url: '/auth/signup',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({
                fullName: fullName,
                email: email,
                password: password,
                images: images ? images : null
            }),
            success: function () {
                showFeedback('authMessage', 'Sign up successful! You can now log in.', false);
            },
            error: function (e) {
                var msg = 'Sign up failed';
                if (e && e.responseJSON && e.responseJSON.description) {
                    msg = e.responseJSON.description;
                }
                showFeedback('authMessage', msg, true);
            }
        });
    });

    $('#refreshTokenBtn').click(function () {
        if (!localStorage.refreshToken) {
            showFeedback('feedback', 'No refresh token in localStorage.', true);
            return;
        }
        $.ajax({
            type: 'POST',
            url: '/auth/refresh',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ refreshToken: localStorage.refreshToken }),
            success: function (data) {
                localStorage.token = data.token;
                localStorage.refreshToken = data.refreshToken;
                showFeedback('feedback', 'Token refreshed successfully! Old token revoked in database.', false);
                loadProfileAndTokens();
            },
            error: function (e) {
                var msg = 'Refresh token failed.';
                if (e && e.responseJSON && e.responseJSON.detail) {
                    msg = e.responseJSON.detail;
                }
                showFeedback('feedback', msg, true);
            }
        });
    });

    $('#revokeCurrentBtn').click(function () {
        if (!localStorage.token) {
            return;
        }
        revokeSpecificToken(localStorage.token);
    });

    $('#revokeAllBtn').click(function () {
        if (!localStorage.token) {
            return;
        }
        $.ajax({
            type: 'POST',
            url: '/auth/revoke-all',
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
            },
            success: function () {
                localStorage.clear();
                window.location.href = '/login';
            },
            error: function () {
                showFeedback('feedback', 'Failed to revoke all tokens.', true);
            }
        });
    });

    $('#reloadTokensBtn').click(function () {
        loadUserTokens();
    });
});
